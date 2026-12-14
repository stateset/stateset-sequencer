"""Offline checks for mixed load, resource and replica accounting."""
import json
import os
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest

from check_commonware_soak import verify_soak, violations
from commonware_soak import (
    ADMISSIONS_PER_START, RECEIPT_ORDER, RESTART_ORDER, check_decisions, percentiles, process_sample, summarize_load,
    summarize_samples, validate_load, verify_replicas, write_report,
)


class SoakTests(unittest.TestCase):
    def report(self):
        timings = [dict(batch=i, startedMs=i*1000, finishedMs=i*1000+100, clientMs=100, startDelayMs=0,
                        scheduledToVerifiedMs=100, highestReceiptHeight=i+2) for i in range(10)]
        samples = []
        for n in range(3):
            voters = [dict(height=n*6+1, pending=0, sqlPending=0, lagBlocks=0, peakRssBytes=1200,
                           rssBytes=1000, cpuSeconds=n, unlinkedBytes=0, stateDirectoryBytes=1,
                           databaseBytes=2, blockedWriter=False) for _ in range(4)]
            if n == 1:
                voters[0].update(blockedWriter=True, lagBlocks=2)
            samples.append(dict(voters=voters, elapsedMs=n*5050, walPosition=n*100))
        load = summarize_load((10, 1, 2), timings, 10.05)
        load["eventsPerStore"] = [16, 4]
        return dict(status="passed", benchmark="verified-soak", topology="loopback", transport="mtls",
                    binarySha256="1"*64, simplexSettings=dict(profile="lan"), maxClients=16,
                    peerTransport=dict(profile="standard", dialFrequencyMs=500, reservationCooldownMs=1000),
                    seconds=10, batchesPerSecond=1, batchSize=2, projectionPauseSeconds=4, pausedVoter=0,
                    timings=timings, samples=samples, load=load, resources=summarize_samples(samples),
                    overload=dict(queuedBeforeRestart=512, http429Responses=3, retriedEvents=2,
                                  fourthVoterRestart=dict(stoppedHeight=15, firstHeight=16, loadedCheckpointHeight=5,
                                                         firstStatusMs=1600, replayedBlocks=10, replayedEvents=15),
                                  restoredQuorumToDrainMs=2400, retryToDrainMs=50, fourthVoterCatchUpMs=1800),
                    agreement=dict(verifiedReceipts=534, identicalReplicas=4, orderedDecisionsSha256="2"*64,
                                   acceptedEventsSha256="3"*64,
                                   counts=dict(accepted=532, versionConflict=1, duplicateCommand=1)))

    def test_recompute_and_enforce_soak_limits(self):
        metrics = verify_soak(self.report())
        self.assertEqual(metrics["verifiedReceipts"], 534)
        self.assertEqual(list(violations(metrics, {"min-seconds": 10, "min-rate": 2, "max-p99-ms": 100})), [])
        self.assertEqual(len(list(violations(metrics, {"min-rate": 3, "max-p95-ms": 99,
                                                       "max-queue-drain-ms": 2000, "max-catch-up-ms": 1799}))), 4)
        for bad in (0, -1, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                list(violations(metrics, {"min-rate": bad}))

    def test_invalid_soak_cannot_pass_by_changing_the_summary(self):
        report = self.report()
        for mutate in (lambda r: r.update(status="failed"),
                       lambda r: r["timings"].pop(),
                       lambda r: r["timings"][3].update(batch=5),
                       lambda r: r["timings"][3].update(scheduledToVerifiedMs=1),
                       lambda r: r["load"]["scheduledToVerifiedMs"].update(p99=1),
                       lambda r: r["load"].update(verifiedPerSecond=1000),
                       lambda r: r["samples"][1]["voters"][0].update(blockedWriter=False),
                       lambda r: r["samples"][-1]["voters"][0].update(pending=1),
                       lambda r: r["samples"][1].update(walPosition=300),
                       lambda r: r["resources"]["voters"][1].update(peakRssBytes=1),
                       lambda r: r["agreement"]["counts"].update(accepted=534),
                       lambda r: r["overload"]["fourthVoterRestart"].update(firstStatusMs=1900),
                       lambda r: r["overload"]["fourthVoterRestart"].update(loadedCheckpointHeight=10),
                       lambda r: r["overload"]["fourthVoterRestart"].update(replayedEvents=21),
                       lambda r: r["overload"].update(retriedEvents=0)):
            modified = deepcopy(report)
            mutate(modified)
            with self.assertRaises(AssertionError):
                verify_soak(modified)

    def test_verify_restart_timings_against_observed_replay(self):
        report = self.report()
        with self.assertRaises(AssertionError):
            verify_soak(report, require_recovery=True)
        trace = report["overload"]["fourthVoterRestart"]
        trace["recovery"] = dict(startupMs=50, databaseInitMs=3, replayMs=15, recoveredHeight=15,
                                 replayedBlocks=10, replayedEvents=15, archiveRestoreMs=None,
                                 checkpoint=dict(bytes=1000, readMs=1, verifyMs=2, rebuildMs=20))
        verify_soak(report, require_recovery=True)
        for changes in (dict(replayedEvents=16), dict(replayedBlocks=9), dict(recoveredHeight=16),
                        dict(startupMs=40), dict(startupMs=1601), dict(replayMs=-1), dict(archiveRestoreMs=0),
                        dict(checkpoint=None)):
            bad = deepcopy(report)
            bad["overload"]["fourthVoterRestart"]["recovery"].update(changes)
            with self.assertRaises(AssertionError):
                verify_soak(bad)
        trace.update(loadedCheckpointHeight=0, replayedBlocks=15, replayedEvents=20)
        trace["recovery"].update(checkpoint=None, replayedBlocks=15, replayedEvents=20)
        verify_soak(report, require_recovery=True)

    def test_rejoin_milestones_use_the_clock_for_each_poll(self):
        report = self.report()
        trace = report["overload"]["fourthVoterRestart"]
        trace["observations"] = [
            dict(statusMs=1600, readyMs=1610, peersMs=1620, height=16, events=20,
                 pending=0, connected=1, voting=0, ready=False),
            dict(statusMs=1700, readyMs=1710, peersMs=1720, height=19, events=534,
                 pending=0, connected=3, voting=2, ready=True),
        ]
        trace["milestones"] = dict(firstPeerMs=1620, firstVotingPeerMs=1720, firstNewBlockMs=1600,
                                    firstReadyMs=1710, allDecisionsMs=1700)
        verify_soak(report)
        for changes in (dict(ready=False), dict(peersMs=1801), dict(height=15), dict(events=533),
                        dict(connected=1), dict(readyMs=1699)):
            bad = deepcopy(report)
            bad["overload"]["fourthVoterRestart"]["observations"][-1].update(changes)
            with self.assertRaises(AssertionError):
                verify_soak(bad)
        trace["milestones"]["firstPeerMs"] = 1600
        with self.assertRaises(AssertionError):
            verify_soak(report)

    def test_restart_comparison_binds_trials_to_one_ledger(self):
        report = self.report()
        recovery = dict(startupMs=50, databaseInitMs=5, replayMs=10, recoveredHeight=15,
                        replayedBlocks=10, replayedEvents=15, archiveRestoreMs=None,
                        checkpoint=dict(bytes=1000, readMs=1, verifyMs=2, rebuildMs=20))
        report["overload"]["fourthVoterRestart"]["recovery"] = recovery
        trials = []
        for n, build in enumerate(RESTART_ORDER):
            trial = dict(build=build, firstStatusMs=100 + n)
            if build == "current":
                trial.update(firstStatusMs=90 + n, recovery=dict(recovery, recoveredHeight=30))
            trials.append(trial)
        database = dict(height=30, decisions=534, pending=0, tipSha256="a"*64, orderedDecisionsSha256="2"*64,
                        acceptedEventsSha256="3"*64)
        report["restartComparison"] = dict(baselineSha256="b"*64, checkpointSha256="c"*64, checkpointBytes=1000,
                                           database=database, loadedCheckpointHeight=20, replayedEvents=15,
                                           trials=trials, forcedCheckpoint=False)
        metrics = verify_soak(report)
        self.assertEqual(metrics["baselineMedianRestartMs"], 103.5)
        self.assertEqual(metrics["currentMedianRestartMs"], 93.5)
        for mutate in (lambda c: c["trials"].pop(),
                       lambda c: c["trials"][0].update(build="current"),
                       lambda c: c["trials"][1].update(firstStatusMs=float("nan")),
                       lambda c: c["database"].update(acceptedEventsSha256="d"*64),
                       lambda c: c.update(checkpointBytes=999), lambda c: c.update(replayedEvents=16),
                       lambda c: c.update(baselineSha256=report["binarySha256"]),
                       lambda c: c.update(forcedCheckpoint=True)):
            bad = deepcopy(report)
            mutate(bad["restartComparison"])
            with self.assertRaises(AssertionError):
                verify_soak(bad)

    def client_report(self):
        report = self.report()
        for row in report["timings"]:
            receipts = dict(lookupMs=35, verificationMs=5, publicationMs=10, backoffMs=15, groupedLookups=2,
                            individualLookups=0, emptyGroups=1, awaitingCertificateResponses=1,
                            publishedFiles=2, publicationBatches=1)
            row["clientStages"] = dict(preparationMs=5, admissionMs=10, receiptsMs=65, totalMs=80,
                                       receiptStages=receipts)
        return report

    def test_admission_times_reconcile_with_winning_request_and_server(self):
        report = self.client_report()
        report["load"].update(summarize_load((10, 1, 2), report["timings"], 10.05))
        with self.assertRaises(AssertionError):
            verify_soak(report, require_admission_stages=True)
        for row in report["timings"]:
            winner = dict(connectMs=1, elapsedMs=5, server=dict(validationMs=1, writerMs=1, quorumMs=1))
            stages = dict(clientSetupMs=1, refreshAndEncodeMs=1, requestsMs=6, verificationMs=1,
                          publicationMs=1, backoffMs=0, rounds=1, winningRequest=winner)
            row["clientStages"].update(directoryMs=3, admissionStages=stages)
        report["load"].update(summarize_load((10, 1, 2), report["timings"], 10.05))
        summary = report["load"]["clientStages"]["admissionStages"]
        self.assertEqual(summary["connectionsObserved"], 10)
        self.assertEqual(summary["quorumMs"]["p95"], 1)
        starts = []
        for build in RESTART_ORDER:
            client = deepcopy(report["timings"][0]["clientStages"])
            if build == "baseline":
                client["admissionStages"]["winningRequest"]["server"] = None
            starts.append(dict(build=build, samples=[client] * ADMISSIONS_PER_START))
        report["admissionComparison"] = dict(events=2, voter=0, baselineSha256="b"*64, starts=starts)
        self.assertEqual(verify_soak(report, require_admission_stages=True)["currentMedianAdmissionMs"], 10)
        for mutate in (lambda c: c.update(directoryMs=6),
                       lambda c: c["admissionStages"].update(rounds=0),
                       lambda c: c["admissionStages"].update(publicationMs=3),
                       lambda c: c["admissionStages"]["winningRequest"].update(connectMs=None),
                       lambda c: c["admissionStages"]["winningRequest"].update(elapsedMs=8),
                       lambda c: c["admissionStages"]["winningRequest"].update(server=None),
                       lambda c: c["admissionStages"]["winningRequest"]["server"].update(writerMs=-1),
                       lambda c: c["admissionStages"]["winningRequest"]["server"].update(quorumMs=5)):
            bad = deepcopy(report)
            mutate(bad["timings"][3]["clientStages"])
            with self.assertRaises(AssertionError):
                verify_soak(bad)
        for mutate in (lambda c: c.update(totalMs=0), lambda c: c["receiptStages"].update(publishedFiles=0)):
            bad = deepcopy(report)
            mutate(bad["admissionComparison"]["starts"][0]["samples"][0])
            with self.assertRaises(AssertionError):
                verify_soak(bad)
        starts[-1]["samples"].pop()
        with self.assertRaises(AssertionError):
            verify_soak(report)

    def test_receipt_stages_and_comparison_require_complete_consistent_samples(self):
        with self.assertRaises(AssertionError):
            verify_soak(self.report(), require_receipt_stages=True)
        report = self.client_report()
        load = summarize_load((10, 1, 2), report["timings"], 10.05)
        report["load"].update(load)
        self.assertEqual(load["clientStages"]["publishedFiles"], 20)
        self.assertEqual(load["clientStages"]["publicationMs"]["p95"], 10)
        trials = [dict(build=b, clientMs=4 if b == "current" else 8) for b in RECEIPT_ORDER]
        report["receiptComparison"] = dict(events=2, baselineSha256="b"*64, proofsSha256="c"*64, trials=trials)
        metrics = verify_soak(report, require_receipt_stages=True)
        self.assertEqual(metrics["baselineMedianReceiptMs"], 8)
        self.assertEqual(metrics["currentMedianReceiptMs"], 4)
        for changes in (dict(publishedFiles=1), dict(emptyGroups=2), dict(backoffMs=float("nan")),
                        dict(publicationMs=11), dict(verificationMs=-1), dict(individualLookups=True)):
            bad = deepcopy(report)
            bad["timings"][0]["clientStages"]["receiptStages"].update(changes)
            with self.assertRaises(AssertionError):
                verify_soak(bad)
        for mutate in (lambda r: r["timings"][0].pop("clientStages"),
                       lambda r: r["timings"][1]["clientStages"].update(totalMs=101),
                       lambda r: r["load"]["clientStages"]["lookupMs"].update(p99=1),
                       lambda r: r["receiptComparison"]["trials"].pop(),
                       lambda r: r["receiptComparison"]["trials"][1].update(build="baseline"),
                       lambda r: r["receiptComparison"].update(events=1),
                       lambda r: r["receiptComparison"].update(baselineSha256=r["binarySha256"])):
            bad = deepcopy(report)
            mutate(bad)
            with self.assertRaises((AssertionError, KeyError)):
                verify_soak(bad)

    def test_load_bounds(self):
        for good in [(10, 1, 2), (60, 32, 64), (1024, 2, 64)]:
            validate_load(good)
        for bad in [(9, 2, 8), (10, 0, 2), (10, 33, 2), (12, 1, 1), (10, 1, 65), (1025, 2, 64)]:
            with self.subTest(config=bad), self.assertRaises(ValueError):
                validate_load(bad)

    def test_order_and_controls_are_per_stream(self):
        def proof(h, pos, event, store, order, command, result):
            return h, pos, (event, "tenant", store, order, command), result

        one = {"accepted": {"sequence": 1}}
        rows = [
            proof(4, 0, "a", "hot", "order", "cmd1", one),
            proof(4, 1, "b", "hot", "order", "cmd2", {"version_conflict": {"actual": 1}}),
            proof(6, 0, "c", "other", "order", "cmd1", one),
            proof(7, 0, "d", "hot", "other", "cmd1", "duplicate_command"),
            proof(7, 1, "e", "hot", "other", "cmd2", {"accepted": {"sequence": 2}}),
        ]
        outcomes, accepted, counts = check_decisions(list(reversed(rows)))
        self.assertEqual([r[2] for r in outcomes], list("abcde"))
        self.assertEqual([r[-1] for r in accepted], list("aec"))
        self.assertEqual(counts, {"accepted": 3, "versionConflict": 1, "duplicateCommand": 1})
        for invalid in [rows + [rows[0]], rows[:1] + rows[2:] + [rows[1][0:3] + (one,)],
                        [(4, 1, *rows[0][2:])], [rows[0], (8, 0, *rows[0][2:])]]:
            with self.assertRaises(AssertionError):
                check_decisions(invalid)

    def test_replica_check_detects_wrong_effect_or_order(self):
        rows = [(9, 0, ("a", "t", "s", "order", "cmd"), {"accepted": {"sequence": 1}})]
        projection = "t|s|1|a"
        outcome = '9|0|a|t|s|{"accepted":{"sequence":1}}'

        def query(i, sql):
            return projection if "FROM ves_events" in sql else outcome

        self.assertEqual(verify_replicas(query, rows)["identicalReplicas"], 4)
        for before, after in [(projection, "t|s|2|a"), (projection, ""), (outcome, outcome.replace("9|", "8|"))]:
            def corrupt(i, sql):
                data = query(i, sql)
                return after if i == 3 and data == before else data
            with self.assertRaises(AssertionError):
                verify_replicas(corrupt, rows)

    def test_resource_accounting_is_per_process_and_wal_is_cluster_wide(self):
        baseline = dict(height=1, pending=2, sqlPending=3, lagBlocks=2, peakRssBytes=15, unlinkedBytes=6,
                        rssBytes=11, cpuSeconds=1.25, stateDirectoryBytes=1, databaseBytes=52)
        end = dict(baseline, height=3, pending=0, sqlPending=0, cpuSeconds=2.25, databaseBytes=62)
        samples = [dict(elapsedMs=0, walPosition=40, voters=[baseline] * 4),
                   dict(elapsedMs=2000, walPosition=53, voters=[end] * 4)]
        report = summarize_samples(samples)
        self.assertEqual(report["clusterWalBytes"], 13)
        self.assertEqual(report["voters"][1]["databaseDeltaBytes"], 10)
        self.assertEqual(report["voters"][2]["peakPending"], 3)
        self.assertEqual(report["voters"][3]["cpuSeconds"], 1)
        end["sqlPending"] = 1
        with self.assertRaises(AssertionError):
            summarize_samples(samples)

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires procfs")
    def test_scratch_storage_counts_an_open_unlinked_file_once(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            journal = directory / "journal"
            journal.write_bytes(b"journal")
            baseline = process_sample(os.getpid(), directory)
            with tempfile.TemporaryFile(dir=root) as scratch:
                scratch.write(b"x" * 8192)
                scratch.flush()
                allocated = os.fstat(scratch.fileno()).st_blocks * 512
                self.assertGreater(allocated, 0)
                with os.fdopen(os.dup(scratch.fileno()), "rb"):
                    row = process_sample(os.getpid(), directory)
                self.assertEqual(row["unlinkedBytes"] - baseline["unlinkedBytes"], allocated)
                self.assertEqual(row["stateDirectoryBytes"], journal.stat().st_blocks * 512)
            self.assertEqual(process_sample(os.getpid(), directory)["unlinkedBytes"], baseline["unlinkedBytes"])

    def test_nearest_rank_includes_tail(self):
        self.assertEqual(percentiles(range(1, 101)), {"p50": 50, "p95": 95, "p99": 99, "p100": 100})

    def test_throughput_includes_late_verification_and_latency_includes_client_backlog(self):
        rows = [dict(finishedMs=i * 1000 + 100, clientMs=100, startDelayMs=0, scheduledToVerifiedMs=100)
                for i in range(10)]
        config = (10, 1, 2)
        self.assertEqual(summarize_load(config, rows, 10)["verifiedPerSecond"], 2)
        rows[8].update(finishedMs=10500, clientMs=2500, scheduledToVerifiedMs=2500)
        rows[9].update(finishedMs=12500, clientMs=500, startDelayMs=3000, scheduledToVerifiedMs=3500)
        summary = summarize_load(config, rows, 13)
        self.assertEqual(summary["startedWithinWindow"], 18)
        self.assertEqual(summary["verifiedWithinWindow"], 16)
        self.assertEqual(summary["verifiedPerSecond"], 1.6)
        self.assertEqual(summary["scheduledToVerifiedMs"]["p99"], 3500)
        self.assertEqual(summary["drainAfterWindowMs"], 3000)
        with self.assertRaises(AssertionError):
            summarize_load(config, rows[:-1], 13)

    def test_report_is_private_and_never_overwrites_a_trial(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "trial.json"
            write_report(path, {"status": "failed"})
            with self.assertRaises(FileExistsError):
                write_report(path, {"status": "passed"})
            self.assertEqual(json.loads(path.read_bytes()), {"status": "failed"})
            self.assertEqual(path.stat().st_mode & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
