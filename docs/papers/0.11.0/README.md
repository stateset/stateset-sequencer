# StateSet Sequencer papers

**0.11.0 candidate · 14 December 2026 · implementation snapshot `3fbee4b`**

| Paper | Purpose | Editions |
| --- | --- | --- |
| Technical whitepaper | Architecture, trust, client behavior, verified example and recovery results | [PDF](whitepaper.pdf) · [HTML](whitepaper.html) · [Markdown](whitepaper.md) |
| Protocol yellow paper | Transition rules, byte formats, proof checks, invariants and verification vectors | [PDF](yellowpaper.pdf) · [HTML](yellowpaper.html) · [Markdown](yellowpaper.md) |

The documents cover the default PostgreSQL path and the optional Commonware Simplex validator. The validator remains a development deployment. These papers describe a specific implementation revision. The application arguments and local measurements do not replace an independent security review or deployment qualification.

## Check the example

The synthetic exercise contains public test material from a disposable four-voter network. Never use the example committee to verify a real deployment. Keep real requests and proofs private.

Run the following from this directory with Python 3.8 or newer. No third-party Python dependencies are needed for the replay.

```sh
python3 example/check_example.py
```

To verify the Ed25519 signatures and Commonware finalization as well, use a trusted `ves-validator` from the implementation revision identified in the yellow paper. You can run the following from the repository root.

```sh
cargo +1.99.0 build --release --locked --no-default-features --features commonware --bin ves-validator
python3 docs/papers/0.11.0/example/check_example.py --validator target/release/ves-validator
```

Expect six decisions, four acceptances, one version conflict and one duplicate command. See the [measurement notes](measurements/README.md) to review the separate outage experiments. Those records use different synthetic committees from the six-event proof.

## Rebuild the documents

Edit the two Markdown manuscripts. The renderer reads the source, [print styles](print.css) and [measurement archive](measurements/outages.zip). It requires Python 3.10 or later, Python Markdown, Playwright with Chromium, and fonts compatible with TeX Gyre Pagella, Liberation Sans and DejaVu Sans Mono. In an environment with these installed, run `python3 render.py` from this directory. To use a particular browser executable, supply `--chromium PATH`. The renderer writes both HTML and PDF editions and checks the page fit.

The [older whitepaper](../../whitepaper.md) and [older yellow paper](../../yellowpaper.md) document prior versions.
