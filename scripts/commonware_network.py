"""Local TCP links for testing live Commonware validators with encrypted traffic."""
import asyncio
from functools import partial
from itertools import combinations
import json
from threading import Thread


class Links:
    """One listener per ordered pair, with both directions of a link cut together."""

    def __init__(self, directory, manifest, base, count):
        self.loop = asyncio.new_event_loop()
        self.thread = Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        self.servers = []
        self.connections = {}
        self.delay = 0
        self.allowed = set(combinations(range(count), 2))
        try:
            keys = {int(addr.rsplit(":", 1)[1]) - base: key
                    for key, addr in manifest["validators"].items()}
            if manifest.get("rotation"):
                rotation = manifest["rotation"]
                keys[int(rotation["address"].rsplit(":", 1)[1]) - base] = rotation["standby"]
            assert set(keys) == set(range(count))
            self._run(self._listen(directory, base, keys))
        except BaseException:
            self.close()
            raise

    def _run(self, operation):
        return asyncio.run_coroutine_threadsafe(operation, self.loop).result(timeout=10)

    async def _listen(self, directory, base, keys):
        for source in keys:
            routes = []
            for dest, peer in keys.items():
                if source == dest:
                    continue
                edge = tuple(sorted((source, dest)))
                handler = partial(self._connect, edge, base + dest)
                server = await asyncio.start_server(handler, "127.0.0.1", 0)
                self.servers.append(server)
                port = server.sockets[0].getsockname()[1]
                routes.append({"peer": peer, "via": f"127.0.0.1:{port}"})
            (directory / f"routes-{source}.json").write_text(json.dumps(routes))

    async def _forward(self, reader, writer):
        while data := await reader.read(65536):
            if self.delay:
                await asyncio.sleep(self.delay)
            writer.write(data)
            await writer.drain()

    async def _connect(self, edge, port, reader, writer):
        if edge not in self.allowed:
            writer.transport.abort()
            return
        task = asyncio.current_task()
        self.connections[task] = edge
        outgoing = None
        pumps = []
        try:
            incoming, outgoing = await asyncio.open_connection("127.0.0.1", port)
            pumps = [asyncio.create_task(self._forward(reader, outgoing)),
                     asyncio.create_task(self._forward(incoming, writer))]
            await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
        except OSError:
            # A validator may still be binding its peer listener.
            pass
        finally:
            self.connections.pop(task)
            writer.transport.abort()
            if outgoing:
                outgoing.transport.abort()
            for pump in pumps:
                pump.cancel()
            await asyncio.gather(*pumps, return_exceptions=True)

    async def _configure(self, groups, delay):
        self.allowed = {edge for group in groups for edge in combinations(sorted(group), 2)}
        self.delay = delay
        # Close established sockets as well as rejecting future dials.
        dropped = [task for task, edge in self.connections.items() if edge not in self.allowed]
        for task in dropped:
            task.cancel()
        await asyncio.gather(*dropped, return_exceptions=True)

    def partition(self, *groups, delay=0):
        self._run(self._configure(groups, delay))

    async def _connected(self):
        return set(self.connections.values()) == self.allowed

    def connected(self):
        return self._run(self._connected())

    async def _shutdown(self):
        for server in self.servers:
            server.close()
        await asyncio.gather(*(server.wait_closed() for server in self.servers))
        await self._configure([], 0)

    def close(self):
        try:
            self._run(self._shutdown())
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(timeout=5)
            self.loop.close()
