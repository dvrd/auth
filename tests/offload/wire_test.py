"""Source-bound admission controls; no compiler, HTTP or authentication calls."""
import ast
from pathlib import Path
import time
import unittest

WIRE = Path(__file__).with_name('wire.py')


def admission_function():
    tree = ast.parse(WIRE.read_text())
    helper = next(node for node in tree.body
                  if isinstance(node, ast.FunctionDef) and node.name == 'wait_password_admission')
    namespace = {'time': time}
    exec(compile(ast.Module(body=[helper], type_ignores=[]), str(WIRE), 'exec'), namespace)
    return namespace['wait_password_admission']


class Clock:
    def __init__(self):
        self.value = 0.0
        self.pauses = []

    def now(self):
        return self.value

    def pause(self, seconds):
        self.pauses.append(seconds)
        self.value += seconds


class Admission(unittest.TestCase):
    def test_observes_predequeue_until_exact_two_running_four_retained(self):
        clock = Clock(); observed = iter([(1, 3, 4), (1, 3, 4), (2, 2, 4)])
        calls = []
        def observe(remaining):
            calls.append(remaining)
            return next(observed)
        result = admission_function()(observe, clock.now, clock.pause)
        self.assertEqual(result['state'], (2, 2, 4))
        self.assertEqual(result['first_state'], (1, 3, 4))
        self.assertEqual(result['samples'], 3)
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(0 < remaining <= 3 for remaining in calls))
        self.assertEqual(clock.pauses, [.005, .005])

    def test_stable_predequeue_times_out_with_last_state_without_replay(self):
        clock = Clock(); calls = []
        def observe(remaining):
            calls.append(remaining)
            return (1, 3, 4)
        with self.assertRaisesRegex(AssertionError,
                r'password admission timeout.*last=\(1, 3, 4\).*elapsed=3.000'):
            admission_function()(observe, clock.now, clock.pause)
        self.assertAlmostEqual(clock.value, 3)
        self.assertLessEqual(len(calls), 602)
        self.assertTrue(all(0 < remaining <= 3 for remaining in calls))

    def test_exact_state_returned_after_deadline_is_not_accepted(self):
        clock = Clock(); calls = []
        def observe(_):
            calls.append('GET /stats')
            clock.value = 3.001
            return (2, 2, 4)
        with self.assertRaisesRegex(AssertionError,
                r'last=\(2, 2, 4\).*elapsed=3.001'):
            admission_function()(observe, clock.now, clock.pause)
        self.assertEqual(calls, ['GET /stats'])

    def test_completed_or_underadmitted_jobs_do_not_satisfy_barrier(self):
        for state in [(2, 1, 3), (1, 2, 4), (0, 0, 0), (1, 1, 2)]:
            with self.subTest(state=state):
                clock = Clock()
                with self.assertRaisesRegex(AssertionError, 'password admission timeout'):
                    admission_function()(lambda _: state, clock.now, clock.pause)

    def test_read_failure_stops_without_retry_or_mutation(self):
        clock = Clock(); calls = []
        def observe(_):
            calls.append('GET /stats')
            raise OSError('owned read failed')
        with self.assertRaisesRegex(OSError, 'owned read failed'):
            admission_function()(observe, clock.now, clock.pause)
        self.assertEqual(calls, ['GET /stats'])
        self.assertEqual(clock.pauses, [])

    def test_real_callsite_observes_only_stats_before_unchanged_overload(self):
        tree = ast.parse(WIRE.read_text())
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
        request = lambda node: (isinstance(node.func, ast.Attribute)
            and node.func.attr == 'request' and isinstance(node.func.value, ast.Name)
            and node.func.value.id == 'probe')
        functions = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)
                     and n.name == 'password_stats']
        self.assertEqual(len(functions), 1)
        reads = [n for n in ast.walk(functions[0]) if isinstance(n, ast.Call) and request(n)]
        self.assertEqual([[ast.literal_eval(a) for a in n.args] for n in reads],
                         [['GET', '/stats']])
        barrier = next(n for n in calls if isinstance(n.func, ast.Name)
                       and n.func.id == 'wait_password_admission')
        overload = next(n for n in calls if request(n) and n.lineno > barrier.lineno)
        self.assertEqual([ast.literal_eval(a) for a in overload.args[:2]],
                         ['POST', '/api/v1/sessions'])
        self.assertIn('assert overloaded.status == 503', WIRE.read_text())
        self.assertIn('for _ in range(20):', WIRE.read_text())
        self.assertIn("assert time.monotonic() - started < 0.5", WIRE.read_text())


if __name__ == '__main__':
    unittest.main()
