"""Present already checked outage measurements without loading remote assets."""

from html import escape
from statistics import median

PEER_FIELDS = (("First connection", "firstConnectedMs"), ("All connected", "allConnectedMs"),
               ("First voting peer", "firstVotingPeerMs"), ("All voting", "allVotingPeersMs"))


def trial_key(trial):
    voter = trial["stoppedVoter"]
    return (trial["round"], voter) if "round" in trial else voter


def trial_label(trial):
    prefix = f"Round {trial['round']} · " if "round" in trial else ""
    return f"{prefix}Voter {trial['stoppedVoter']}"


def database_details(crash):
    before = crash["before"]
    return (f'PostgreSQL recovered height {before["height"]:,}, {before["decisions"]:,} decisions '
            f'and {before["pending"]:,} pending events before replay. '
            f'SQL ready in {crash["sqlReadyMs"]:,.0f} ms. Snapshot check took {crash["snapshotCheckMs"]:,.0f} ms.')


def voter_summaries(trials):
    """Include every scheduled trial, keeping slow restarts visible."""
    for voter in sorted({t["stoppedVoter"] for t in trials}):
        group = [t for t in trials if t["stoppedVoter"] == voter]
        times = [t["outage"]["restartToVerifiedHeightMs"] for t in group]
        rejoined = sum(bool(t["outage"].get("caughtUpUnderLoad") and t["outage"]["returningVoterAcknowledgedEvents"])
                       for t in group)
        yield (f"Voter {voter} rejoined under load in {rejoined} of {len(group)} trials. "
               f"Median catch-up {median(times):,.0f} ms. Slowest {max(times):,.0f} ms.")


def peer_times(peers):
    for label, key in PEER_FIELDS:
        yield label, f"{peers[key]:,.0f} ms" if peers[key] is not None else "Unobserved"


def peer_activity(trials):
    if not all("peerRecovery" in t for t in trials):
        return ""
    connected = sum(t["peerRecovery"]["allVotingPeersMs"] is not None for t in trials)
    observations = f"All voting peers observed in {connected} of {len(trials)} trials."
    if all("peerWork" in t for t in trials):
        dials, ip, subnet, concurrent = (sum(t["peerWork"][key] for t in trials)
                                         for key in ("dialAttempts", "ipLimited", "subnetLimited", "concurrentLimited"))
        observations += (f" {dials:,} dial attempts. Handshake limits reached {ip:,} times by IP, "
                         f"{subnet:,} by subnet and {concurrent:,} by concurrency.")
    return observations


def dial_directions(trial):
    """Summarize observed outbound targets, without publishing identities."""
    def targets(row):
        return ", ".join(str(i) for i, count in enumerate(row["dialsByTarget"]) if count) or "none"

    initial = " · ".join(f"{i} → {targets(row)}" for i, row in enumerate(trial["peerCountersBefore"]))
    voter = trial["stoppedVoter"]
    after = targets(trial["peerCountersAfter"][voter])
    return f"Dial directions before load {initial}. Voter {voter} dialed after restart → {after}."


def measurements(trials, reference):
    """Pair by round and voter index. Never drop a slow round from the comparison."""
    metrics = [
        ("Catch-up", lambda t: t["outage"]["restartToVerifiedHeightMs"]),
        ("Verification gap", lambda t: t["outage"]["longestVerificationGapMs"]),
        ("Healthy p95", lambda t: t["phases"][0]["scheduledToVerifiedMs"]["p95"]),
        ("Outage p95", lambda t: t["phases"][1]["scheduledToVerifiedMs"]["p95"]),
        ("Recovery p95", lambda t: t["phases"][2]["scheduledToVerifiedMs"]["p95"]),
    ]
    if "postgresCrash" in trials[0]:
        metrics.append(("PostgreSQL ready", lambda t: t["postgresCrash"]["sqlReadyMs"]))
        metrics.append(("Snapshot check", lambda t: t["postgresCrash"]["snapshotCheckMs"]))
    for label, field in (("Online first p50", "onlineFirstAdmissionMs"), ("Offline first p50", "offlineFirstAdmissionMs")):
        if all(field in t["outage"] for t in [*trials, *reference.values()]):
            metrics.append((label, lambda t, key=field: t["outage"][key]["p50"]))
    if all("recovery" in t for t in [*trials, *reference.values()]):
        metrics.append(("First API response", lambda t: t["recovery"]["firstResponseMs"]))
        metrics.append(("Response to ready", lambda t: t["recovery"]["readyMs"] - t["recovery"]["firstResponseMs"]))
    for label, field in (("First connection", "firstConnectedMs"), ("First voting peer", "firstVotingPeerMs"),
                         ("All voting peers", "allVotingPeersMs")):
        # Never compute a median over just the targets that reconnected.
        if all(t.get("peerRecovery", {}).get(field) is not None for t in [*trials, *reference.values()]):
            metrics.append((label, lambda t, key=field: t["peerRecovery"][key]))
    for name, read in metrics:
        current = {trial_key(t): read(t) for t in trials}
        previous = {key: read(reference[key]) for key in current} if reference else {}
        yield name, current, previous


def chart(name, current, previous):
    maximum = max(*current.values(), *previous.values(), 1)
    rows = []
    for voter, value in current.items():
        bars = []
        for label, data in (("Previous", previous), ("Current", current)):
            if data:
                width = 100 * data[voter] / maximum
                bars.append(f'<div class="bar"><span class="sr">{label}</span>'
                            f'<i class="{label}" style="width:{width:.2f}%"></i>'
                            f'<b>{data[voter]:,.0f}</b></div>')
        target = f"R{voter[0]} · V{voter[1]}" if isinstance(voter, tuple) else f"Voter {voter}"
        rows.append(f'<div class="row"><span>{target}</span><div>{"".join(bars)}</div></div>')
    summary = f'Median {median(current.values()):,.0f} ms'
    if previous:
        improved = sum(current[v] < previous[v] for v in current)
        summary += f' · Previously {median(previous.values()):,.0f} ms · Lower for {improved} of {len(current)}'
    return f'<section><h2>{name}</h2><p>{summary}</p>{"".join(rows)}</section>'


def run_description(label, trials):
    trial = trials[0]
    if trial["topology"] != "ssh":
        location = "Single-host lab · " + trial.get("peerNetwork", {}).get("name", "loopback")
    elif not all(t.get("hostGroups") for t in trials):
        location = "SSH inventory · Incomplete Linux ID observations"
    elif all(indices == list(range(4)) for t in trials for indices in t["hostGroups"].values()):
        location = "SSH inventory · Four different Linux boot and machine IDs"
    else:
        location = "SSH inventory · Shared or unavailable Linux IDs"
    profile = "Simplex " + trial["simplexSettings"]["profile"]
    if peer := trial.get("peerTransport"):
        profile += (f' · Peers {peer["profile"]} · Dial interval {peer["dialFrequencyMs"]} ms'
                    f' · Cooldown {peer["reservationCooldownMs"]} ms')
    return (f'<p><strong>{label}</strong> · {escape(profile)} · {escape(location)}<br>'
            f'<code>{escape(trial["binarySha256"])}</code></p>')


def voter_details(trial, previous):
    fields = (("First response", "firstResponseMs"), ("First local advance", "firstAdvanceMs"),
              ("Target known", "targetKnownMs"), ("Target committed", "targetCommittedMs"),
              ("Ready at target", "readyMs"))
    lines = []
    for label, data in (("Previous", previous), ("Current", trial)):
        if not data:
            continue
        outage = data["outage"]
        lines.append(f'<h3>{label}</h3><p>{outage["verifiedWhileDown"]:,} events verified during the outage · '
                     f'{outage["freshVerifiedPerSecond"]:.2f} events/s · '
                     f'{outage["returningVoterAcknowledgedEvents"]:,} events acknowledged by the returning voter</p>')
        for name, key in (("Online", "onlineFirstAdmissionMs"), ("Offline", "offlineFirstAdmissionMs")):
            if stats := outage.get(key):
                lines.append(f'<p>{name} endpoint first · Admission p50 {stats["p50"]:,.2f} ms · '
                             f'p95 {stats["p95"]:,.2f} ms</p>')
        if crash := data.get("postgresCrash"):
            lines.append(f'<p>{database_details(crash)}</p>')
        if progress := data.get("recovery"):
            cells = ''.join(f'<div><dt>{name}</dt><dd>{progress[key]:,.0f} ms</dd></div>' for name, key in fields)
            lines.append(f'<dl>{cells}<div><dt>Peak observed lag</dt><dd>{progress["peakLagBlocks"]:,} blocks</dd></div></dl>')
        else:
            lines.append('<p>This report predates recovery milestones.</p>')
        if peers := data.get("peerRecovery"):
            lines.append("<dl>")
            for name, value in peer_times(peers):
                lines.append(f"<div><dt>{name}</dt><dd>{value}</dd></div>")
            lines.append("</dl>")
        if work := data.get("peerWork"):
            lines.append(f'<p>{work["dialAttempts"]:,} dial attempts · Handshakes rate limited by IP '
                         f'{work["ipLimited"]:,} · By subnet {work["subnetLimited"]:,} · '
                         f'By concurrency {work["concurrentLimited"]:,}</p>')
        if "peerKeyOrder" in data:
            lines.append(f"<p>{dial_directions(data)}</p>")
    return f'<details><summary>{trial_label(trial)}</summary>{"".join(lines)}</details>'


STYLE = """
*{box-sizing:border-box}
body{background:#f3f6fa;color:#172f48;font:16px/1.5 system-ui;margin:0}
main{max-width:1080px;margin:auto;padding:clamp(14px,4vw,48px)}
h1,h2,h3{letter-spacing:-.025em;line-height:1.2;margin:.25em 0}
h1{font-size:clamp(28px,5vw,44px)}h2{font-size:21px}
p{margin:.45em 0 1em;color:#395470}code{overflow-wrap:anywhere}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,390px),1fr));gap:16px}
section,details,aside{border:1px solid #d5dee8;background:white;border-radius:12px;padding:20px}
details,aside{margin-top:12px}summary{cursor:pointer;font-weight:700}
aside{border-color:#b34a23;color:#9b3914}.row{display:grid;grid-template-columns:60px 1fr;align-items:center;
gap:6px;font-size:14px;margin:.8em auto}.bar{padding-right:66px;position:relative;height:21px}
.bar b{position:absolute;right:0;top:0;font-variant-numeric:tabular-nums}
i{display:inline-block;height:9px;border-radius:2px;width:24px}
.Current{background:#007367}.Previous{background:#8499b6}dl{display:flex;flex-wrap:wrap;gap:15px}
dt{font-size:.85em}dd{font-size:18px;font-weight:650;margin:0}.sr{position:absolute;clip-path:inset(50%)}
@media print{section,details{break-inside:avoid}body{print-color-adjust:exact}}
"""


def render_html(trials, reference, failures):
    """Show distribution across voters. Never interpret a local lab as independent infrastructure."""
    first = trials[0]
    total = sum(t["agreement"]["verifiedReceipts"] for t in trials)
    down = sum(t["outage"]["verifiedWhileDown"] for t in trials)
    rate = first["batchesPerSecond"] * first["batchSize"]
    charts = ''.join(chart(*row) for row in measurements(trials, reference))
    details = ''.join(voter_details(t, reference.get(trial_key(t))) for t in trials)
    rounds = max(t.get("round", 1) for t in trials)
    fault = "Validator and PostgreSQL crash" if "postgresCrash" in first else "Validator crash"
    if first.get("postgresCrash", {}).get("waitedForPending"):
        fault += " with a forced inbox backlog"
    repeated = ""
    if rounds > 1:
        repeated = '<section><h2>Rejoins under load in the current run</h2>'
        repeated += ''.join(f'<p>{line}</p>' for line in voter_summaries(trials))
        repeated += '<p>Chart labels identify the round (R) and stopped voter (V).</p></section>'
    warning = ""
    admission = ""
    if "offlineFirstAdmissionMs" in first["outage"]:
        admission = ("<p>Online first and offline first show admission time by the first endpoint tried. "
                     "Only batches submitted and verified entirely during the confirmed outage count.</p>")
    if failures:
        items = "".join(f'<li>{escape(message)}</li>' for message in failures)
        warning = f'<aside><strong>Missed targets</strong><ul>{items}</ul></aside>'
    legend = '<i class="Current"></i> Current'
    if trial_peer := first.get("peerTransport"):
        legend += " · " + escape(trial_peer["profile"]) + " peers"
    runs = run_description("Current", trials)
    if reference:
        runs = run_description("Previous", list(reference.values())) + runs
        prior = '<i class="Previous"></i> Previous'
        if peer := reference[trial_key(first)].get("peerTransport"):
            prior += " · " + escape(peer["profile"]) + " peers"
        legend = prior + " &nbsp; " + legend
    activity = ""
    if summary := peer_activity(trials):
        activity = '<section><h2>Peer observations across the committee</h2>'
        if reference:
            activity += f'<p><strong>Previous</strong> · {peer_activity(list(reference.values()))}</p>'
        activity += f'<p><strong>Current</strong> · {summary}</p>'
        if "peerWork" in first:
            activity += ("<p>Counts cover the three survivors during the workload and the returning voter "
                         "from restart through drain. One handshake can reach multiple limits.</p>")
        activity += ("<p>A voting peer is connected and has a recorded vote. "
                     "The first peer check follows a readiness response, including HTTP 503. "
                     "A peer may have connected before that response. "
                     "Peer timing charts require an observation for every trial.</p></section>")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Commonware voter recovery</title><style>{STYLE}</style></head><body><main>
<strong>STATESET · COMMONWARE SIMPLEX</strong><h1>Voter recovery under load</h1>
<p>{fault} · {len(trials)} trials · {rate} scheduled events/s · {first['secondsPerPhase']} seconds per phase</p>
<section><h2>{total:,} verified receipts in the current run</h2>
All four replicas agreed in each trial. Clients submitted and verified {down:,} events entirely during outages.</section>
{warning}{repeated}<p>{legend} &nbsp; Time in milliseconds · Lower is better</p>
<div class="grid">{charts}</div>{admission}
<p>Each target has one trial per round. Medians give each trial equal weight. Each trial uses a fresh committee.
Catch-up ends at the first ready poll at or above the highest receipt height verified before restart.</p>{activity}
<h2>Recovery milestones</h2><p>Open each voter for timings from the restart request, including polling delay.</p>
{details}<h2>Run details</h2>{runs}
<p>Linux ID checks can reveal shared operating systems. Physical separation requires independent verification.</p>
</main></body></html>"""
