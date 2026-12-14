"""Offline checks for the multi-host benchmark."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
from threading import Event
import unittest
from unittest.mock import Mock, patch

from check_commonware_outage import match_trials, positive, read_trials, verify_trial, violations
from commonware_benchmark import (
    check_peer_settings, get_voter, order_digest, peer_counters, peer_counts, record_peer_settings,
    validate_load, voting_peer_counts,
)
from commonware_cluster import (
    binary_digest, bootstrap_committee, check_committee, check_host_groups, host_groups, inventory,
)
from commonware_compare import PROFILES, compare, schedule, summarize
from commonware_host import database_snapshot, host_tokens, install, ordered_digest, shutdown_state
from commonware_outage import (
    exercise, load_config, outage_summary, peer_recovery, peer_schedule, peer_work, phase_summary, recovery_summary,
    trial_filename, trial_schedule, verify_crash_prefix, verify_postgres_crash,
)
from commonware_outage_report import measurements, peer_activity, render_html
from commonware_ssh_lab import run_lab


class OutageTests(unittest.TestCase):
    def setUp(self):
        self.times = dict(stopRequestedMs=10000, stoppedMs=10100, restartRequestedMs=20000, restartedMs=20100)

        def timing(index, start, end, height, signers):
            return dict(batch=index, startedMs=start, finishedMs=end, highestReceiptHeight=height,
                        admissionSigners=signers)

        self.rows = [
            timing(9, 9100, 11000, 9, [0, 1, 2]),  # initiated before the crash
            timing(10, 10100, 11300, 10, [0, 1, 2]),  # boundary, ambiguous
            timing(11, 11400, 12000, 13, [0, 1, 2]),
            timing(12, 13000, 16000, 12, [0, 1, 2]),
            timing(19, 19400, 20200, 14, [0, 1, 3]),  # completed after restart
            timing(23, 23000, 24000, 15, [1, 2, 3]),
        ]
        self.samples = [
            dict(startedMs=20110, elapsedMs=20200, voters=[None] * 4),
            dict(startedMs=20210, elapsedMs=20300, voters=[None] * 3 + [{"height": 12}]),
            dict(startedMs=21100, elapsedMs=21300, voters=[None] * 3 + [{"height": 13}]),
        ]

    def test_outage_requires_three_full_phases_within_fixture_limits(self):
        self.assertEqual(load_config((30, 5, 12)), (90, 5, 12))
        for config in [(9, 2, 8), (22, 32, 64), (10, 0, 8)]:
            with self.assertRaises(ValueError):
                load_config(config)

    def test_only_fresh_work_counts_and_recovery_must_reach_verified_height(self):
        result = outage_summary(self.rows, self.samples, self.times, 3, 4)
        self.assertEqual(result["verifiedWhileDown"], 8)
        self.assertEqual(result["failedEndpointFirstEvents"], 4)
        self.assertEqual(result["longestVerificationGapMs"], 4000)
        self.assertEqual(result["stopToFirstFreshVerifiedMs"], 2000)
        self.assertEqual(result["preRestartVerifiedHeight"], 13)
        self.assertEqual(result["restartToVerifiedHeightMs"], 1300)
        self.assertTrue(result["caughtUpUnderLoad"])
        self.assertEqual(result["returningVoterAcknowledgedEvents"], 4)
        with self.assertRaisesRegex(AssertionError, "height"):
            outage_summary(self.rows, self.samples[:-1], self.times, 3, 4)

    def test_admission_split_excludes_clients_spanning_crash_or_restart(self):
        for row, duration in zip(self.rows, [1000, 1000, 165, 18, 800, 800]):
            row["clientStages"] = dict(admissionMs=duration)
        result = outage_summary(self.rows, self.samples, self.times, 3, 4)
        self.assertEqual(result["offlineFirstAdmissionMs"]["p95"], 165)
        self.assertEqual(result["onlineFirstAdmissionMs"]["p95"], 18)

    def test_rejects_unproven_outage_and_wrong_signer(self):
        with self.assertRaisesRegex(AssertionError, "fresh"):
            outage_summary(self.rows[:2] + self.rows[4:], self.samples, self.times, 3, 4)
        with self.assertRaisesRegex(AssertionError, "stopped voter first"):
            outage_summary(self.rows[3:], self.samples, self.times, 3, 4)
        self.rows[2]["admissionSigners"] = [0, 1, 3]
        with self.assertRaisesRegex(AssertionError, "wrong quorum"):
            outage_summary(self.rows, self.samples, self.times, 3, 4)

    @patch("commonware_benchmark.HTTPSConnection")
    def test_unready_response_never_counts_as_a_ready_vote(self, connection):
        response = connection.return_value.getresponse.return_value
        response.status = 503
        response.read.return_value = b'{"status": "catching_up"}'
        args = ("localhost", argparse.Namespace(context=None), "token", "/v1/ready")
        self.assertIsNone(get_voter(*args))
        self.assertEqual(get_voter(*args, include_unready=True), {"status": "catching_up"})
        connection.return_value.request.side_effect = ConnectionRefusedError
        self.assertIsNone(get_voter(*args, include_unready=True))

    def test_recovery_milestones_require_ready_at_the_proven_height(self):
        def poll(at, status=None, height=0, known=0, age=0):
            sample = dict(startedMs=at - 10, elapsedMs=at, voters=[None] * 4, unready=[None] * 4)
            if status:
                key = "voters" if status == "advancing" else "unready"
                sample[key][3] = dict(status=status, height=height, knownHeight=known, lagBlocks=known - height,
                                      lastAdvanceAgeMs=age, stallAfterMs=15000)
            return sample

        samples = [
            poll(20105, "advancing", 13, 13),  # started before restart completed
            poll(20200),
            poll(20300, "starting", 8, 8, None),
            poll(20400, "advancing", 9, 10),
            poll(20500, "catching_up", 10, 15),
            poll(20600, "catching_up", 13, 16),
            poll(20700, "stalled", 13, 16, 15000),
            poll(20800, "advancing", 16, 17),
            poll(20900, "catching_up", 16, 30),  # outside measured recovery
        ]
        summary = outage_summary(self.rows, samples, self.times, 3, 4)
        progress = recovery_summary(samples, self.times, 3, summary)
        self.assertEqual(progress, dict(firstResponseMs=300, firstAdvanceMs=400, targetKnownMs=500,
                                        targetCommittedMs=600, readyMs=800, peakLagBlocks=5))
        with self.assertRaisesRegex(AssertionError, "unverified"):
            recovery_summary(samples[:-2], self.times, 3, summary)
        samples[4]["voters"][3] = samples[4]["unready"][3]
        with self.assertRaisesRegex(AssertionError, "conflicting"):
            recovery_summary(samples, self.times, 3, summary)

    def test_peer_observations_exclude_self_nonmembers_and_disconnected_votes(self):
        identities = ["a", "b", "c", "d"]
        metrics = """
network_tracker_directory_connected{peer="a"} 777
network_tracker_directory_connected{peer="b"} 778
network_tracker_directory_connected{peer="c"} 779
network_tracker_directory_connected{peer="d"} 0
network_tracker_directory_connected{peer="outsider"} 800
simplex_batcher_latest_vote{peer="a"} 49
simplex_batcher_latest_vote{peer="b"} 50
simplex_batcher_latest_vote{peer="c"} 0
simplex_batcher_latest_vote{peer="d"} 51
simplex_batcher_latest_vote{peer="outsider"} 52"""
        self.assertEqual(peer_counts(identities, 0, metrics), dict(connected=2, voting=1))
        self.assertEqual(voting_peer_counts(identities, [metrics] * 4), [1, 1, 2, 2])

    def test_transport_settings_are_checked_after_restart_and_match_the_requested_profile(self):
        standard = dict(profile="standard", dialFrequencyMs=1000, reservationCooldownMs=5000)
        local = dict(profile="standard", dialFrequencyMs=500, reservationCooldownMs=1000)
        responsive = dict(profile="responsive", dialFrequencyMs=250, reservationCooldownMs=1000)
        check_peer_settings(standard, None, False)
        check_peer_settings(local, "standard", True)
        check_peer_settings(dict(standard, profile="directed"), "directed", False)
        check_peer_settings(dict(local, profile="directed"), "directed", True)
        for loopback in (False, True):
            check_peer_settings(dict(responsive, profile="directed-responsive"), "directed-responsive", loopback)
            with self.assertRaises(AssertionError):
                check_peer_settings(dict(standard, profile="directed-responsive"), "directed-responsive", loopback)
        check_peer_settings(None, None, False)
        report = {}
        for _ in range(4):
            record_peer_settings(report, dict(peerTransport=responsive), "responsive", False)
        self.assertEqual(report["peerTransport"], responsive)
        for changed in (None, standard, dict(responsive, dialFrequencyMs=200)):
            with self.assertRaises(AssertionError):
                record_peer_settings(report, dict(peerTransport=changed), "responsive", False)
        with self.assertRaises(AssertionError):
            check_peer_settings(local, "standard", False)
        with self.assertRaises(AssertionError):
            record_peer_settings(dict(peerTransport=None), dict(peerTransport=standard), None, False)

    def test_peer_counters_reset_only_on_the_returning_voter(self):
        metrics = """
network_dialer_attempts_total{peer="a"} 3
network_dialer_attempts_total{peer="b"} 7
network_listener_handshake_ip_rate_limited_total 1
network_listener_handshake_subnet_rate_limited_total 2
network_listener_handshake_concurrent_rate_limited_total 0
"""
        before = [peer_counters(metrics) for _ in range(4)]
        indexed = peer_counters(metrics, identities=["b", "d", "a", "c"])
        self.assertEqual(indexed["dialsByTarget"], [7, 0, 3, 0])
        with self.assertRaisesRegex(AssertionError, "outside"):
            peer_counters(metrics, identities=["a", "d", "c", "e"])
        self.assertEqual(before[0], dict(dialAttempts=10, ipLimited=1, subnetLimited=2, concurrentLimited=0))
        after = [dict(row, dialAttempts=13, ipLimited=3) for row in before]
        after[2] = dict(dialAttempts=2, ipLimited=1, subnetLimited=0, concurrentLimited=0)
        self.assertEqual(peer_work(before, after, 2),
                         dict(dialAttempts=11, ipLimited=7, subnetLimited=0, concurrentLimited=0))
        with self.assertRaisesRegex(AssertionError, "reset"):
            peer_work(before, after, 1)
        inbound_only = "\n".join(line for line in metrics.splitlines() if "dialer" not in line)
        self.assertEqual(peer_counters(inbound_only)["dialAttempts"], 0)
        for invalid in (metrics.replace('peer="b"', 'peer="a"'), metrics.replace('} 7', '} -7')):
            with self.assertRaisesRegex(AssertionError, "dial counter"):
                peer_counters(invalid)
        for invalid in (inbound_only * 2, metrics.replace("subnet", "none")):
            with self.assertRaisesRegex(AssertionError, "handshake counter"):
                peer_counters(invalid)

    def test_directed_dials_follow_key_order_and_exclude_reverse_dials_after_restart(self):
        def row(*targets):
            counts = [targets.count(i) for i in range(4)]
            return dict(dialAttempts=len(targets), dialsByTarget=counts, ipLimited=0, subnetLimited=0,
                        concurrentLimited=0)

        order = [2, 0, 3, 1]
        before = [row(1, 3), row(2), row(0, 3), row(1)]
        after = [row(3), row(2), row(0, 0, 3), row(1)]
        self.assertEqual(peer_work(before, after, 0, key_order=order)["dialAttempts"], 2)
        for change in (row(0, 3), row(2), row(3, 1, 2), dict(row(3), dialAttempts=0)):
            with self.subTest(change=change), self.assertRaises(AssertionError):
                peer_work(before, [change, *after[1:]], 0, key_order=order)
        with self.assertRaisesRegex(AssertionError, "direction"):
            peer_work([row(3), *before[1:]], after, 0, key_order=order)
        with self.assertRaisesRegex(AssertionError, "identity order"):
            peer_work(before, after, 0, key_order=[2, 0, 0, 1])
        with self.assertRaisesRegex(AssertionError, "counter reset"):
            peer_work([*before[:2], row(0, 3, 3), before[3]], after, 0, key_order=order)

    def test_partial_reconnection_does_not_bias_comparison(self):
        def trial(voter, all_voting):
            return dict(stoppedVoter=voter, phases=[dict(scheduledToVerifiedMs=dict(p95=100))] * 3,
                        outage=dict(restartToVerifiedHeightMs=12, longestVerificationGapMs=550),
                        peerRecovery=dict(firstConnectedMs=5, firstVotingPeerMs=11, allVotingPeersMs=all_voting),
                        peerWork=dict(dialAttempts=14, ipLimited=2, subnetLimited=1, concurrentLimited=0))

        trials = [trial(1, 150), trial(2, 200)]
        reference = {1: trial(1, 100), 2: trial(2, None)}
        labels = [label for label, *_ in measurements(trials, reference)]
        self.assertIn("First connection", labels)
        self.assertIn("First voting peer", labels)
        self.assertNotIn("All voting peers", labels)
        self.assertIn("All voting peers", [label for label, *_ in measurements(trials, {})])
        activity = peer_activity(list(reference.values()))
        self.assertIn("1 of 2 trials", activity)
        self.assertIn("28 dial attempts", activity)
        self.assertIn("4 times by IP, 2 by subnet", activity)

    def test_readiness_split_respects_first_response_and_older_reports(self):
        def trial(first):
            return dict(stoppedVoter=2, phases=[dict(scheduledToVerifiedMs=dict(p95=100))] * 3,
                        outage=dict(restartToVerifiedHeightMs=3000, longestVerificationGapMs=550),
                        recovery=dict(firstResponseMs=first, readyMs=3000))

        current = [trial(1000)]
        reference = {2: trial(3000)}
        rows = {label: (new[2], old[2]) for label, new, old in measurements(current, reference)}
        self.assertEqual(rows["First API response"], (1000, 3000))
        self.assertEqual(rows["Response to ready"], (2000, 0))
        del reference[2]["recovery"]
        labels = [label for label, *_ in measurements(current, reference)]
        self.assertNotIn("First API response", labels)
        self.assertNotIn("Response to ready", labels)

    def test_peer_profile_pairs_alternate_and_keep_all_other_settings_fixed(self):
        profiles = ("standard", "responsive")
        self.assertEqual(list(peer_schedule([1, 3], profiles)),
                         [(1, "standard"), (1, "responsive"), (3, "responsive"), (3, "standard")])
        self.assertEqual(list(peer_schedule([2, 0], (None,))), [(2, None), (0, None)])
        base = dict(binarySha256="binary", committeeSha256="first", stoppedVoter=2,
                    simplexSettings=dict(profile="lan", leaderTimeoutMs=800),
                    topology="ssh-lab", voterSites=list("abcd"), clientSite="client", secondsPerPhase=30,
                    batchesPerSecond=5, batchSize=12, maxClients=16, peerTransport=dict(profile="standard"))
        trial = dict(base, committeeSha256="second", peerTransport=dict(profile="responsive"))
        self.assertEqual(match_trials([trial], [base], compare_peers=True)[2], base)
        with self.assertRaisesRegex(ValueError, "peer settings differ"):
            match_trials([trial], [base])
        for change in (dict(simplexSettings=dict(profile="lan", leaderTimeoutMs=1200)),
                       dict(binarySha256="other"), dict(peerTransport=None), dict(peerWork={}),
                       dict(peerTransport=base["peerTransport"])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                match_trials([dict(trial, **change)], [base], compare_peers=True)

    def test_peer_milestones_use_scrape_time_and_preserve_missing_observations(self):
        samples = self.samples
        for sample in samples:
            sample["unready"] = [None] * 4
        samples[1]["peers"] = dict(elapsedMs=20330, connected=1, voting=0)
        samples[2]["peers"] = dict(elapsedMs=21390, connected=3, voting=2)
        self.assertEqual(peer_recovery(samples, self.times, 3),
                         dict(firstConnectedMs=330, allConnectedMs=1390,
                              firstVotingPeerMs=1390, allVotingPeersMs=None))
        samples[1]["peers"].update(voting=2)
        with self.assertRaisesRegex(AssertionError, "invalid peer counts"):
            peer_recovery(samples, self.times, 3)
        samples[1]["peers"].update(elapsedMs=20299)
        with self.assertRaisesRegex(AssertionError, "predates"):
            peer_recovery(samples, self.times, 3)

    def test_latency_remains_with_the_scheduled_phase(self):
        timings = [dict(batch=i, startedMs=i * 1000, finishedMs=i * 1000 + 100,
                        startDelayMs=0, scheduledToVerifiedMs=100) for i in range(30)]
        timings[19].update(startedMs=21000, finishedMs=21400, startDelayMs=2000, scheduledToVerifiedMs=2400)
        healthy, outage, recovery = phase_summary((10, 1, 8), timings)
        self.assertEqual([phase["verifiedInWindow"] for phase in (healthy, outage, recovery)], [80, 72, 80])
        self.assertEqual(outage["scheduledToVerifiedMs"]["p99"], 2400)
        self.assertEqual(outage["startDelayMs"]["p99"], 2000)
        self.assertEqual(outage["startedInWindow"], 72)
        with self.assertRaises(AssertionError):
            phase_summary((10, 1, 8), timings[:-1])

    def test_limits_include_recovery_and_accept_exact_thresholds(self):
        limits = argparse.Namespace(max_p95_ms=100, max_p99_ms=200, max_gap_ms=500, max_recovery_ms=900,
                                    min_outage_rate=20, require_rejoin=True)
        trial = dict(phases=[dict(phase=name, scheduledToVerifiedMs={"p95": 100, "p99": 200})
                             for name in ("healthy", "outage", "recovery")],
                     outage=dict(longestVerificationGapMs=500, restartToVerifiedHeightMs=900,
                                 freshVerifiedPerSecond=20, caughtUpUnderLoad=True, returningVoterAcknowledgedEvents=8))
        self.assertEqual(list(violations(trial, limits)), [])
        limits.max_offline_first_gap_ms = 75
        self.assertIn("missing online-first", next(violations(trial, limits)))
        trial["outage"].update(onlineFirstAdmissionMs=dict(p50=25.01), offlineFirstAdmissionMs=dict(p50=100.02))
        self.assertIn("75.01 ms", next(violations(trial, limits)))
        trial["outage"]["offlineFirstAdmissionMs"]["p50"] = 100.01
        self.assertEqual(list(violations(trial, limits)), [])
        limits.max_all_peers_ms = 50
        self.assertIn("no observation", next(violations(trial, limits)))
        trial["peerRecovery"] = dict(allVotingPeersMs=51)
        self.assertIn("exceeding", next(violations(trial, limits)))
        trial["peerRecovery"]["allVotingPeersMs"] = 50
        self.assertEqual(list(violations(trial, limits)), [])
        trial["phases"][2]["scheduledToVerifiedMs"]["p99"] = 201
        trial["outage"].update(freshVerifiedPerSecond=19, returningVoterAcknowledgedEvents=0)
        errors = list(violations(trial, limits))
        self.assertEqual(len(errors), 3)
        self.assertIn("recovery p99", errors[0])
        for value in ["0", "NaN", "-1", "inf"]:
            with self.assertRaises(ValueError):
                positive(value)

    def test_checker_requires_every_planned_trial(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            plan = dict(outageVoters=[0, 1])
            (directory / "plan.json").write_text(json.dumps(plan))
            (directory / "summary.json").write_text(json.dumps(dict(**plan, trials=[dict(stoppedVoter=0)])))
            with self.assertRaisesRegex(AssertionError, "missing"):
                read_trials(directory)

    def test_checker_rejects_a_rebuilt_validator_at_the_same_path(self):
        with tempfile.TemporaryDirectory() as root, patch("check_commonware_outage.verify_trial"):
            directory = Path(root)
            binary = directory / "ves-validator"
            binary.write_bytes(b"tested binary")
            plan = dict(outageVoters=[0], binarySha256=binary_digest(binary))
            trial = dict(stoppedVoter=0, committeeSha256="a" * 64, binarySha256=plan["binarySha256"])
            (directory / "plan.json").write_text(json.dumps(plan))
            (directory / "summary.json").write_text(json.dumps(dict(plan, trials=[trial])))
            (directory / trial_filename(trial)).write_text(json.dumps(trial))
            self.assertEqual(read_trials(directory, binary=binary), [trial])
            binary.write_bytes(b"later rebuild")
            with self.assertRaisesRegex(ValueError, "validator build differs"):
                read_trials(directory, binary=binary)
            self.assertEqual(read_trials(directory), [trial])

    def test_rounds_rotate_targets_and_reverse_each_pair(self):
        schedule = list(trial_schedule([2, 0], ("standard", "responsive"), 2))
        self.assertEqual(schedule, [
            (1, 2, "standard"), (1, 2, "responsive"), (1, 0, "responsive"), (1, 0, "standard"),
            (2, 0, "standard"), (2, 0, "responsive"), (2, 2, "responsive"), (2, 2, "standard"),
        ])
        self.assertEqual(trial_filename(dict(stoppedVoter=3)), "voter-3.json")
        self.assertEqual(trial_filename(dict(round=2, stoppedVoter=3)), "round-2-voter-3.json")

    def test_repeated_trials_require_the_planned_round_and_fresh_committees(self):
        with tempfile.TemporaryDirectory() as root, patch("check_commonware_outage.verify_trial"):
            directory = Path(root)
            plan = dict(rounds=2, outageVoters=[0, 2])
            (directory / "plan.json").write_text(json.dumps(plan))
            trials = [dict(round=r, stoppedVoter=v, committeeSha256=str((r, v)))
                      for r, v, _ in trial_schedule(plan["outageVoters"], (None,), plan["rounds"])]
            for trial in trials:
                (directory / trial_filename(trial)).write_text(json.dumps(trial))

            def read(rows):
                (directory / "summary.json").write_text(json.dumps(dict(plan, trials=rows)))
                return read_trials(directory)

            self.assertEqual(read(trials), trials)
            for rows in (trials[:-1], trials + trials[:1], trials[:2] * 2, trials[::-1],
                         trials[:3] + [dict(trials[-1], round=1)]):
                with self.assertRaises(AssertionError):
                    read(rows)

    def test_crash_snapshot_rejects_a_clean_stop_and_mismatched_recovery(self):
        self.assertEqual(shutdown_state("Other: data\nDatabase cluster state:   in production\n"), "in production")
        with self.assertRaises(RuntimeError):
            shutdown_state("unrecognized output")
        before = dict(tipSha256="a" * 64, pendingSha256="b" * 64, orderedDecisionsSha256="c" * 64,
                      acceptedEventsSha256="d" * 64, height=30, decisions=10, pending=1)
        crash = dict(before=before, after=dict(before), shutdownState="in production", started=True,
                     sqlReadyMs=500, snapshotCheckMs=40)
        report = dict(postgresCrash=crash, load=dict(events=20),
                      boundaries=dict(restartedMs=1600, restartRequestedMs=1000))
        verify_postgres_crash(report, True)
        verify_postgres_crash({}, False)
        for change in (dict(shutdownState="shut down"), dict(after=dict(before, pending=0)),
                       dict(after=dict(before, pendingSha256="f" * 64)), dict(started=False),
                       dict(after=dict(before, tipSha256="e" * 64)), dict(sqlReadyMs=float("nan")),
                       dict(snapshotCheckMs=120), dict(sqlReadyMs=-25)):
            with self.subTest(change=change), self.assertRaises(AssertionError):
                verify_postgres_crash(dict(report, postgresCrash=dict(crash, **change)), True)
        with self.assertRaisesRegex(AssertionError, "unplanned"):
            verify_postgres_crash(report, False)
        with self.assertRaisesRegex(AssertionError, "unclean"):
            verify_postgres_crash({}, True)
        with self.assertRaisesRegex(AssertionError, "wrong pending"):
            verify_postgres_crash(report, True, True)
        crash["waitedForPending"] = True
        verify_postgres_crash(report, True, True)
        crash["before"]["pending"] = crash["after"]["pending"] = 0
        with self.assertRaisesRegex(AssertionError, "empty inbox"):
            verify_postgres_crash(report, True, True)

    def test_crash_prefix_is_bound_to_verified_receipts(self):
        event = ("event", "tenant", "store", "order", "command")
        decision = {"accepted": {"sequence": 1}}
        proofs = [(4, 0, event, decision), (6, 0, ("next", *event[1:]), "duplicate_command")]
        before = dict(height=5, decisions=1,
                      orderedDecisionsSha256=ordered_digest([(4, 0, "event", "tenant", "store", decision)]),
                      acceptedEventsSha256=ordered_digest([("tenant", "store", 1, "event")]))
        verify_crash_prefix(before, proofs)
        for change in (dict(height=6), dict(decisions=0), dict(orderedDecisionsSha256="d" * 64),
                       dict(acceptedEventsSha256="e" * 64)):
            with self.subTest(change=change), self.assertRaisesRegex(AssertionError, "pre-crash"):
                verify_crash_prefix(dict(before, **change), proofs)

    def test_database_snapshot_binds_pending_payload_and_fifo_without_exporting_them(self):
        def snapshot(pending):
            query = Mock(side_effect=["3|" + "a" * 64 + "|2", pending, "", ""])
            return database_snapshot(query)

        first, second = "3|first|abcdef", "4|second|123456"
        result = snapshot(first + "\n" + second)
        self.assertEqual(result["pending"], 2)
        self.assertNotIn("first", json.dumps(result))
        self.assertNotEqual(result, snapshot(second + "\n" + first))
        self.assertNotEqual(result, snapshot(first + "\n" + second + "aa"))
        self.assertEqual(snapshot("")["pending"], 0)
        ids = set()
        database_snapshot(Mock(side_effect=["3|" + "a" * 64 + "|2", first + "\n" + second, "", ""]), ids)
        self.assertEqual(ids, {"first", "second"})

    def test_matches_profiles_by_target_and_rejects_changed_conditions(self):
        first = dict(binarySha256="binary", topology="ssh-lab", clientSite="test-client",
                     voterSites=list("abcd"), secondsPerPhase=30, batchesPerSecond=5, batchSize=12,
                     maxClients=16, stoppedVoter=1, committeeSha256="first", peerNetwork={"name": "regional"})
        second = dict(first, stoppedVoter=2, committeeSha256="second")
        baseline = [second, first]
        trial = dict(first, committeeSha256="third")
        other = dict(second, committeeSha256="fourth")
        self.assertEqual(match_trials([trial, other], baseline)[1], first)
        for change in (dict(binarySha256="other"), dict(batchSize=10), dict(stoppedVoter=3),
                       dict(committeeSha256="second"), dict(peerNetwork={"name": "asymmetric"}),
                       dict(postgresCrash={}), dict(round=2)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                match_trials([dict(trial, **change), other], baseline)

    def test_build_comparison_keeps_the_whole_timing_profile_and_host_layout_fixed(self):
        previous = dict(binarySha256="a" * 64, topology="ssh", clientSite="client", voterSites=list("abcd"),
                        secondsPerPhase=30, batchesPerSecond=5, batchSize=12, maxClients=16,
                        stoppedVoter=2, committeeSha256="c" * 64, simplexSettings=dict(profile="lan", leaderTimeoutMs=800),
                        hostGroups=dict(boot=list(range(4)), machine=list(range(4))))
        current = dict(previous, binarySha256="b" * 64, committeeSha256="d" * 64)
        self.assertEqual(match_trials([current], [previous], compare_builds=True)[2], previous)
        with self.assertRaisesRegex(ValueError, "binarySha256"):
            match_trials([current], [previous])
        for change in (dict(binarySha256=previous["binarySha256"]), dict(committeeSha256=previous["committeeSha256"]),
                       dict(simplexSettings=dict(profile="lan", leaderTimeoutMs=801)), dict(batchesPerSecond=6),
                       dict(peerRecovery={}), dict(outage=dict(offlineFirstAdmissionMs={})),
                       dict(hostGroups=dict(boot=[0] * 4, machine=list(range(4))))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                match_trials([dict(current, **change)], [previous], compare_builds=True)

    def test_strict_host_checker_rejects_labs_and_missing_or_shared_identities(self):
        plan = dict(secondsPerPhase=10, batchesPerSecond=1, batchSize=2, lab=None)
        trial = dict(stoppedVoter=1, status="passed", phase="complete", topology="ssh", transport="mtls")
        with self.assertRaisesRegex(ValueError, "missing Linux"):
            verify_trial(plan, trial, require_distinct_hosts=True)
        with self.assertRaisesRegex(ValueError, "local lab"):
            verify_trial(dict(plan, lab="regional"), dict(trial, topology="ssh-lab"), require_distinct_hosts=True)
        trial["hostGroups"] = dict(boot=[0, 1, 2, 2], machine=list(range(4)))
        with self.assertRaisesRegex(ValueError, "distinct Linux boot"):
            verify_trial(dict(plan, requireDistinctHosts=True), trial)

    def test_visual_report_matches_by_target_and_discloses_missing_host_evidence(self):
        def trial(voter, catchup):
            return dict(stoppedVoter=voter, transport="mtls", topology="ssh", binarySha256="a" * 64,
                        simplexSettings=dict(profile="wan"), secondsPerPhase=10, batchesPerSecond=3, batchSize=2,
                        agreement=dict(verifiedReceipts=180), phases=[dict(scheduledToVerifiedMs=dict(p95=15))] * 3,
                        outage=dict(restartToVerifiedHeightMs=catchup, longestVerificationGapMs=120,
                                    verifiedWhileDown=50, freshVerifiedPerSecond=5, returningVoterAcknowledgedEvents=16))

        trials = [trial(2, 200), trial(1, 600)]
        trials[0]["hostGroups"] = dict(boot=list(range(4)), machine=list(range(4)))
        reference = {1: trial(1, 400), 2: trial(2, 500)}
        name, current, previous = next(measurements(trials, reference))
        self.assertEqual(name, "Catch-up")
        self.assertEqual((current[1], previous[1]), (600, 400))
        page = render_html(trials, reference, ["limit < 400"])
        self.assertIn("Lower for 1 of 2", page)
        self.assertIn("Median 400 ms", page)
        self.assertIn("Incomplete Linux ID observations", page)
        self.assertIn("360 verified receipts", page)
        self.assertIn("limit &lt; 400", page)
        self.assertEqual(page.count("<details>"), 2)
        self.assertNotIn("<script", page)
        self.assertNotIn("Offline first p50", page)
        trials[0]["outage"].update(offlineFirstAdmissionMs=dict(p50=156.5, p95=173.2),
                                   onlineFirstAdmissionMs=dict(p50=6.1, p95=9.2))
        single = render_html(trials[:1], {}, [])
        self.assertIn("Offline first p50", single)
        self.assertIn("Online endpoint first · Admission p50 6.10 ms · p95 9.20 ms", single)
        self.assertIn("Four different Linux", single)
        self.assertNotIn("Missed targets", single)
        repeated = [dict(trial(2, delay), round=n, postgresCrash=dict(
            sqlReadyMs=300, snapshotCheckMs=80, before=dict(height=10, decisions=20, pending=2)))
                    for n, delay in [(1, 400), (2, 1200)]]
        baseline = {(2, 2): repeated[1], (1, 2): repeated[0]}
        _, current, previous = next(measurements(repeated, baseline))
        self.assertEqual(current, {(1, 2): 400, (2, 2): 1200})
        self.assertEqual(previous, current)
        repeated_page = render_html(repeated, baseline, [])
        self.assertIn("Slowest 1,200 ms", repeated_page)
        self.assertIn("Round 2 · Voter 2", repeated_page)
        self.assertIn("2 pending events before replay", repeated_page)
        self.assertIn("PostgreSQL ready", repeated_page)

    def test_unconfirmed_teardown_preserves_diagnostics_and_prevents_success(self):
        with tempfile.TemporaryDirectory() as root:
            example = Path(__file__).resolve().parents[1] / "examples" / "commonware-hosts.json"
            directory = Path(root) / "reports"
            args = argparse.Namespace(output_dir=directory, binary=example, load=[10, 1, 2], outage_voters=[0, 1],
                                      lab=None, simplex_profile="wan")

            def broken(*_, outage_report):
                outage_report.update(phase="teardown", samples=[{"elapsedMs": 1000}])
                raise TimeoutError

            with patch("commonware_outage.run", side_effect=broken), self.assertRaises(TimeoutError):
                exercise(args, inventory(example))
            report = json.loads((directory / "voter-0.json").read_bytes())
            self.assertEqual(report["status"], "failed")
            self.assertEqual(report["failureType"], "TimeoutError")
            self.assertEqual(report["samples"][0]["elapsedMs"], 1000)
            self.assertFalse((directory / "summary.json").exists())
            self.assertFalse((directory / "voter-1.json").exists())

    def test_interrupted_pair_retains_both_trials_without_a_success_summary(self):
        self.check_interrupted_pair(True, "responsive")

    def test_interrupted_directed_pair_preserves_the_selected_profile(self):
        self.check_interrupted_pair("directed", "directed")

    def test_interrupted_directed_responsive_pair_preserves_the_selected_profile(self):
        self.check_interrupted_pair("directed-responsive", "directed-responsive")

    def check_interrupted_pair(self, selection, candidate):
        with tempfile.TemporaryDirectory() as root:
            binary = Path(__file__).resolve()
            directory = Path(root) / "paired"
            args = argparse.Namespace(output_dir=directory, binary=binary, load=[10, 1, 2], outage_voters=[1, 0],
                                      lab="regional", simplex_profile="lan", trace_peers=True, pair_peer_profiles=selection)

            def interrupted(_binary, _load, simplex, voter, _lab, *, outage_report, trace_peers, peer_profile,
                            crash_postgres, trace_admission):
                self.assertEqual(voter, 1)
                self.assertTrue(trace_peers)
                self.assertFalse(crash_postgres)
                if peer_profile == candidate:
                    raise TimeoutError
                outage_report.update(phase="teardown", binarySha256=binary_digest(binary), committeeSha256="first",
                                     clientSite="test-client", voterSites=[f"local-{i}" for i in range(4)],
                                     secondsPerPhase=10, batchesPerSecond=1, batchSize=2,
                                     simplexSettings=dict(profile=simplex), peerTransport=dict(profile=peer_profile),
                                     agreement=dict(identicalReplicas=4, verifiedReceipts=60))

            with patch("commonware_ssh_lab.exercise", side_effect=interrupted), self.assertRaises(TimeoutError):
                exercise(args, None)
            for profile, status in (("standard", "passed"), (candidate, "failed")):
                folder = directory / profile
                plan = json.loads((folder / "plan.json").read_bytes())
                self.assertEqual(plan["peerProfile"], profile)
                self.assertTrue(plan["capturePeerWork"])
                self.assertEqual(json.loads((folder / "voter-1.json").read_bytes())["status"], status)
                self.assertFalse((folder / "summary.json").exists())
                self.assertFalse((folder / "voter-0.json").exists())


class ClusterTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "inventory.json"
        self.example = Path(__file__).resolve().parents[1] / "examples" / "commonware-hosts.json"

    def test_inventory_pins_four_distinct_private_hosts(self):
        self.assertEqual(len(inventory(self.example)["voters"]), 4)
        for change in [
            {"ssh": "-oProxyCommand=bad"}, {"ssh": "bad\nname"}, {"ssh": "ves-east"},
            {"peer": "10.40.0.11:18300"}, {"peer": "10.40.0.11:0"}, {"api": "10.41.0.11:18300"},
            {"peer": "10.41.0.11:18201", "api": "10.41.0.11:18301"},
            {"peer": "192.0.2.10:18200", "api": "192.0.2.10:18300"},
            {"peer": "127.0.0.1:18200", "api": "127.0.0.1:18300"},
            {"extra": "unexpected"},
        ]:
            with self.subTest(change=change):
                plan = inventory(self.example)
                plan["voters"][0].update(change)
                self.path.write_text(json.dumps(plan))
                with self.assertRaises(ValueError):
                    inventory(self.path)
        with self.assertRaises(ValueError):
            inventory(self.example, loopback=True)

    def test_preflight_tokens_are_private_and_scoped_to_one_run_and_identifier(self):
        with patch("commonware_host.Path.read_text", return_value="1" * 32):
            first = host_tokens("a" * 64)
            self.assertEqual(first, host_tokens("a" * 64))
            self.assertNotEqual(first["boot"], first["machine"])
            self.assertNotEqual(first["boot"], host_tokens("b" * 64)["boot"])
        with patch("commonware_host.Path.read_text", side_effect=[PermissionError(), "uninitialized"]):
            self.assertEqual(host_tokens("a" * 64), dict(boot=None, machine=None))
        with patch("commonware_host.Path.read_text", side_effect=["0" * 32, "f" * 32]):
            self.assertEqual(host_tokens("a" * 64), dict(boot=None, machine=None))
        groups = host_groups([first] * 4)
        self.assertEqual(groups, dict(boot=[0] * 4, machine=[0] * 4))
        self.assertNotIn(first["boot"], json.dumps(groups))

    def test_preflight_requires_both_identities_to_be_present_and_distinct(self):
        identities = [dict(boot=f"{i:064x}", machine=f"{i+4:064x}") for i in range(4)]
        check_host_groups(host_groups(identities), require_distinct=True)
        for kind in ("boot", "machine"):
            for token in (None, identities[1][kind]):
                altered = [*identities[:3], dict(identities[3], **{kind: token})]
                groups = host_groups(altered)
                self.assertEqual(groups[kind], [0, 1, 2, None if token is None else 1])
                check_host_groups(groups)
                with self.assertRaisesRegex(ValueError, f"distinct Linux {kind}"):
                    check_host_groups(groups, require_distinct=True)
        for invalid in ([0, True, 2, 3], [1, 1, 2, 3], [0, 0, 1, 3], [0, 1, 2]):
            with self.assertRaises(ValueError):
                check_host_groups(dict(boot=invalid, machine=list(range(4))))
        for invalid in (identities[:3], ["ready"] * 4, [dict(boot="bad", machine=None)] * 4):
            with self.assertRaises(ValueError):
                host_groups(invalid)

    def test_bootstrap_failure_interrupts_peers_waiting_for_shares(self):
        waiting, stopped = Event(), Event()
        nodes = [Mock() for _ in range(4)]

        def block(*args, **kwargs):
            waiting.set()
            self.assertTrue(stopped.wait(3), "peer never received a disconnect")
            raise EOFError

        def fail(*args, **kwargs):
            self.assertTrue(waiting.wait(3))
            raise RuntimeError("bootstrap failed")

        nodes[0].request.side_effect = block
        nodes[0].disconnect.side_effect = stopped.set
        nodes[1].request.side_effect = fail
        for node in nodes[2:]:
            node.request.return_value = dict(committee="{}")
        with ThreadPoolExecutor(max_workers=4) as pool, self.assertRaisesRegex(RuntimeError, "bootstrap failed"):
            bootstrap_committee(nodes, pool, "{}")
        for node in nodes:
            node.disconnect.assert_called_once_with()

    def test_load_limits_include_warmup_and_both_phases(self):
        validate_load((31, 256, 2))
        for config in [(32, 256, 2), (4, 256, 3), (1, 4, 2), (0, 1, 1), (1, 1, 0)]:
            with self.assertRaises(ValueError):
                validate_load(config)

    def test_committee_can_only_add_the_dkg_result(self):
        manifest = dict(chain_id="test", validators={"id": "address"}, agents=[])
        genesis = json.dumps(manifest)
        committee = json.dumps(dict(manifest, public_polynomial="group"))
        check_committee(genesis, [committee] * 4)
        altered = json.dumps(dict(manifest, agents=["extra"], public_polynomial="group"))
        for copies in [[committee] * 3, [genesis] * 4, [altered] * 4, [committee] * 3 + [altered]]:
            with self.assertRaises(ValueError):
                check_committee(genesis, copies)

    def test_corrupt_upload_never_becomes_executable(self):
        binary = self.path.parent / "validator"
        with patch("commonware_host.sys.stdin") as stream:
            stream.buffer = io.BytesIO(b"bad")
            with self.assertRaisesRegex(ValueError, "checksum"):
                install(binary, 3, "0" * 64)
        self.assertEqual(binary.stat().st_mode & 0o111, 0)

    def test_lab_waits_for_cleanup_after_termination(self):
        with patch("commonware_ssh_lab.subprocess.Popen") as launch:
            child = launch.return_value.__enter__.return_value
            child.wait.side_effect = [SystemExit(143), 143]
            with self.assertRaises(SystemExit) as interrupted:
                run_lab(["lab"])
            self.assertEqual(interrupted.exception.code, 143)
            child.terminate.assert_called_once()
            self.assertEqual(child.wait.call_count, 2)
            child.kill.assert_not_called()
            child.wait.side_effect = [KeyboardInterrupt(), subprocess.TimeoutExpired("lab", 120)]
            with self.assertRaisesRegex(RuntimeError, "teardown"):
                run_lab(["lab"])
            child.kill.assert_called_once()

    def test_catchup_checks_sequence_and_exact_event_set(self):
        expected = {"a", "b"}
        self.assertIsNone(order_digest(["1|a"], expected))
        self.assertNotEqual(order_digest(["1|a", "2|b"], expected),
                            order_digest(["1|b", "2|a"], expected))
        for rows in [["1|a", "3|b"], ["1|a", "1|b"], ["1|b", "2|b"], ["1|a", "2|c"],
                     ["1|a", "2|b", "3|b"]]:
            with self.assertRaises(ValueError):
                order_digest(rows, expected)

    def test_profile_schedule_balances_first_position_for_each_outage(self):
        trials = list(schedule(3, [0, 1, 2, 3]))
        self.assertEqual(len(trials), 36)
        for voter in range(4):
            profiles = [profile for _, target, profile in trials if target == voter]
            for shift in range(3):
                self.assertCountEqual(profiles[shift::3], PROFILES)

    def test_summary_separates_slow_rounds_and_offline_leaders(self):
        def run_with(p95):
            sample = dict(timeoutsByReason={"Inactivity": 4, "LeaderTimeout": 3},
                          offlineLeaderTimeoutsByReason={"Inactivity": 4, "LeaderTimeout": 1})
            phase = dict(simplexByVoter={"1": sample}, warmupSimplexByVoter={},
                         eventsPerSecond=20, batchLatencyMs=dict(p95=p95, p99=p95 + 1),
                         stopToFirstVerifiedMs=50)
            return dict(phases=[phase, phase], restartToAgreementMs=100)

        runs = [run_with(p95) for p95 in (100, 3000, 110)]
        result = summarize(runs)["threeVoters"]
        self.assertEqual(result["medianP95Ms"], 110)
        self.assertEqual(result["worstP95Ms"], 3000)
        self.assertEqual(result["onlineLeaderTimeoutObservations"], {"LeaderTimeout": 6})
        self.assertEqual(result["warmupOnlineLeaderTimeoutObservations"], {})
        runs[0]["phases"][1]["simplexByVoter"]["1"]["offlineLeaderTimeoutsByReason"]["Inactivity"] = 7
        with self.assertRaisesRegex(ValueError, "offline leader count"):
            summarize(runs)

    def test_interrupted_comparison_keeps_verified_runs_without_summary(self):
        directory = self.path.parent / "reports"
        args = argparse.Namespace(binary=self.example, output_dir=directory, benchmark=[2, 4, 1],
                                  outage_voters=[1], rounds=1, lab=None)
        plan = inventory(self.example)
        result = dict(binarySha256=binary_digest(self.example), committeeSha256="a" * 64,
                      topology="ssh", clientSite=plan["clientSite"], voterSites=[v["site"] for v in plan["voters"]],
                      batchesPerPhase=2, batchSize=4, concurrency=1, stoppedVoter=1,
                      simplexSettings=dict(profile="standard"), identicalRowsPerReplica=24,
                      phases=[dict(onlineVoters=n, events=8) for n in [4, 3]])
        with patch("commonware_compare.run", side_effect=[result, TimeoutError]) as deploy, redirect_stdout(io.StringIO()):
            with self.assertRaises(TimeoutError):
                compare(args, plan)
            self.assertEqual([call.args[0].simplex_profile for call in deploy.call_args_list], ["standard", "wan"])
        self.assertEqual(json.loads((directory / "round-1-voter-1-standard.json").read_bytes()), result)
        self.assertFalse((directory / "summary.json").exists())
        with self.assertRaises(FileExistsError):
            compare(args, plan)


if __name__ == "__main__":
    unittest.main()
