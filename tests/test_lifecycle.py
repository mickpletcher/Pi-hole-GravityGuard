import unittest
from tools.lifecycle import update

LOG = '# Changelog\n<!-- history -->\nold release'
QUEUE = '## Tier 1 — Safety\n- GU-001: Verify rollback.\n## Tier 2 — Data\n- GU-002: Test history.\n## Tier 3 — UI\n'
PROOF = 'Shipped: fixture\nVerified: recovery test\nAssessment: no live impact'
COMMIT = ('a'*40, '2026-12-31', 'Verify rollback', {'activate_candidate.py', 'docs/completions/GU-001.md'})


class LifecycleTests(unittest.TestCase):
    def run_sync(self, commits, state=(LOG, QUEUE, '# Completed'), proof=PROOF):
        return update(*state, commits, lambda *_: proof)

    def test_move_and_replay(self):
        result = self.run_sync([COMMIT])
        log, queue, done = result
        self.assertIn('old release', log)
        self.assertIn('GU-001: Verify rollback.', done)
        self.assertNotIn('GU-001', queue)
        self.assertIn('GU-003: Add a regression fixture for sandbox activation', queue.split('## Tier 2')[0])
        self.assertEqual(result, self.run_sync([COMMIT], result))

    def test_no_closure_from_title(self):
        result = self.run_sync([('b'*40,'2026-12-30','Complete GU-001',{'README.md'})])
        self.assertEqual(result[1], QUEUE)
        self.assertIn('Complete GU-001', result[0])

    def test_two_completions(self):
        event = (*COMMIT[:3], COMMIT[3] | {'docs/completions/GU-002.md'})
        state = self.run_sync([event])
        self.assertIn('GU-004: Measure', state[1])
        self.assertEqual(state[2].count('**Evidence:**'), 2)

    def test_invalid_evidence(self):
        with self.assertRaises(ValueError):
            self.run_sync([COMMIT], proof='Shipped: fixture')

    def test_unknown(self):
        with self.assertRaises(ValueError):
            self.run_sync([(*COMMIT[:3], {'docs/completions/GU-999.md'})])
