import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import game as game_module  # noqa: E402
from labkit.game import EXERCISES, G, GAME_BYTES, P, Q, GameError, ProxyGame, schnorr_sign, schnorr_verify  # noqa: E402

WORKED = (ROOT / "solutions" / "worked.py").read_text(encoding="utf-8")
CONTROL = (ROOT / "solutions" / "control.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "forge.py").read_text(encoding="utf-8")
CASES = json.loads((ROOT / "fixtures" / "cases.json").read_text(encoding="utf-8"))["cases"]
EXACT = {"muo": True, "lkk": True, "cert-naive": True, "cert": False}


def byte(seed):
    return lambda n: bytes((seed * 37 + i * 11) % 256 for i in range(n))


def play(source, exercise="muo", seed=0):
    return run_game.play(source, exercise, ProxyGame(exercise, byte(seed)))


def load(source):
    namespace = {"__name__": "program"}
    exec(source, namespace)
    return namespace["forge"]


class Direct:
    """The game's methods called the way the page's oracle calls them: several arguments as a list."""

    def __init__(self, game):
        self.g = game

    def view(self):
        return self.g.view([])

    def bob_sign(self, m):
        return self.g.bob_sign(m)

    def sign(self, s, m):
        return self.g.sign([s, m])

    def proxy_sign(self, s, m):
        return self.g.proxy_sign([s, m])

    def certify(self, s, n, k):
        return self.g.certify([s, n, k])

    def warrant_hash(self, r):
        return self.g.warrant_hash(r)


class KitTests(unittest.TestCase):
    def test_group_is_rfc5114_section_2_3(self):
        self.assertEqual((P - 1) % Q, 0)
        self.assertEqual(pow(G, Q, P), 1)
        x_a = int("0881382CDB87660C6DC13E614938D5B9C8B2F248581CC5E31B35454397FCE50E", 16)
        y_a = pow(G, x_a, P)
        self.assertTrue(format(y_a, "x").startswith("2e9380c8323af97545bc4941deb0ec37"))
        r, s = schnorr_sign(12345, b"m", 678)
        self.assertTrue(schnorr_verify(pow(G, 12345, P), b"m", r, s))
        self.assertFalse(schnorr_verify(pow(G, 12345, P), b"n", r, s))
        self.assertFalse(schnorr_verify(pow(G, 12345, P), b"m", r, s + Q))

    def test_shared_browser_python_fixtures(self):
        self.assertEqual(len(CASES), 8)
        for case in CASES:
            raw = bytes.fromhex(case["bytes"])
            game = ProxyGame(case["exercise"], lambda n, raw=raw: raw)
            self.assertEqual(game.view([]), case["view"], case["exercise"])
            # This kit's own copy of the worked program, on this kit's own game, gives the page's answer and verdict.
            again = ProxyGame(case["exercise"], lambda n, raw=raw: raw)
            answer = load(WORKED)(Direct(again))
            self.assertEqual(answer, case["worked"]["answer"], case["exercise"])
            self.assertEqual(again.finish(answer), case["worked"]["won"])
            control = ProxyGame(case["exercise"], lambda n, raw=raw: raw)
            self.assertFalse(control.finish(load(CONTROL)(Direct(control))))
            self.assertEqual(case["control"]["won"], False)
        self.assertEqual([c["worked"]["won"] for c in CASES], [True, True, True, True, True, True, False, False])

    def test_worked_program_wins_exactly_as_predicted(self):
        for exercise, exact in EXACT.items():
            for seed in (1, 2):
                self.assertEqual(play(WORKED, exercise, seed)[0], exact, exercise)
            self.assertFalse(play(CONTROL, exercise, 3)[0], exercise)
            self.assertFalse(play(STARTER, exercise, 4)[0], exercise)

    def test_muo_win_needs_the_k_issued_to_bob(self):
        game = ProxyGame("muo", byte(5))
        v = game.view([])
        q, x = int(v["q"], 16), int(v["x"], 16)
        k2 = pow(G, 7, P)
        sig = game.sign([format((x + 7 * (k2 % q)) % q, "x"), "Purchase order: x"])
        self.assertFalse(game.finish({"message": "Purchase order: x", "signature": {"K": format(k2, "x"), **sig}}))

    def test_arguments_limits_and_sticky_failure(self):
        for call in (lambda g: g.sign(["zz", "m"]), lambda g: g.sign(["a"]), lambda g: g.view(["x"]), lambda g: g.proxy_sign(["a", "m"]), lambda g: g.sign(["a", "x" * 201])):
            g = ProxyGame("muo", byte(1))
            with self.assertRaises(GameError):
                call(g)
            with self.assertRaises(GameError):
                g.view([])
        g = ProxyGame("cert", byte(1))
        for i in range(8):
            g.bob_sign(f"Purchase order: {i}")
        with self.assertRaisesRegex(GameError, "at most 8"):
            g.bob_sign("Purchase order: more")
        h = ProxyGame("lkk", byte(1))
        for _ in range(64):
            h.warrant_hash("ab")
        with self.assertRaisesRegex(GameError, "Too many helper calls"):
            h.warrant_hash("ab")
        for bad in (None, {}, {"message": "m"}, {"message": "m", "signature": {"K": "a", "R": "b"}}, {"message": "m", "signature": {"K": "a", "R": "b", "s": "XY"}}):
            with self.assertRaises(GameError):
                ProxyGame("muo", byte(1)).finish(bad)

    def test_secrets_come_from_the_secrets_module(self):
        with mock.patch.object(game_module.secrets, "token_bytes", wraps=game_module.secrets.token_bytes) as source:
            ProxyGame("muo")
        source.assert_called_once_with(GAME_BYTES)
        self.assertEqual(GAME_BYTES, 320)
        with self.assertRaises(GameError):
            ProxyGame("muo", lambda n: b"abc")

    def test_oracle_offers_six_methods_and_nothing_else(self):
        probe = (
            "def forge(oracle):\n"
            "    assert dir(oracle) == ['bob_sign', 'certify', 'proxy_sign', 'sign', 'view', 'warrant_hash'], dir(oracle)\n"
            "    for name in ('_xb', '_xa', 'finish', 'accepts', 'game', '__dict__'):\n"
            "        try:\n"
            "            getattr(oracle, name)\n"
            "        except AttributeError:\n"
            "            pass\n"
            "        else:\n"
            "            raise RuntimeError('the oracle has ' + name)\n"
            "    v = oracle.view()\n"
            "    return {'message': 'm', 'signature': {'K': v['K'], 'R': '2', 's': '1'}}\n"
        )
        self.assertFalse(play(probe)[0])

    def test_the_game_is_not_in_the_program_process(self):
        search = (
            "import gc, sys\n"
            "def is_game(value):\n"
            "    if type(value).__name__ == 'ProxyGame':\n"
            "        return True\n"
            "    # The game's state holds Bob's secret as the int _xb. (Python 3.14 keeps a dict of interned\n"
            "    # names, '_xb' -> '_xb', which a test on the keys alone mistakes for the game.)\n"
            "    return type(value) is dict and type(value.get('_xb')) is int\n"
            "def forge(oracle):\n"
            "    if any(is_game(value) for value in gc.get_objects()):\n"
            "        raise RuntimeError('found the game with gc')\n"
            "    frame = sys._getframe()\n"
            "    while frame is not None:\n"
            "        if any(is_game(value) for value in frame.f_locals.values()):\n"
            "            raise RuntimeError('found the game on the call stack')\n"
            "        frame = frame.f_back\n"
            "    v = oracle.view()\n"
            "    return {'message': 'm', 'signature': {'K': v['K'], 'R': '2', 's': '1'}}\n"
        )
        self.assertFalse(play(search)[0])
        namespace = {"__name__": "search"}
        exec(search, namespace)
        game = ProxyGame("muo", byte(1))
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            namespace["forge"](game)

    def test_reading_or_changing_the_game_is_an_error_not_a_win(self):
        offers = "This game offers: bob_sign, certify, proxy_sign, sign, view, warrant_hash."
        for source, message in (
            ("def forge(oracle):\n    return oracle._xb\n", f"The oracle has no method '_xb'. {offers}"),
            ("def forge(oracle):\n    oracle.K = 0\n    return {}\n", "The oracle is read-only."),
            ("def forge(oracle):\n    return oracle.finish({})\n", f"The oracle has no method 'finish'. {offers}"),
        ):
            with self.assertRaisesRegex(run_game.GameStopped, re.escape(message), msg=source):
                play(source)

    def test_caught_misuse_still_ends_the_game(self):
        source = "def forge(oracle):\n    oracle.view()\n    try:\n        oracle.sign('zz', '')\n    except Exception:\n        pass\n    return {}\n"
        game = ProxyGame("muo", byte(1))
        with self.assertRaisesRegex(GameError, "hexadecimal"):
            run_game.play(source, "muo", game)
        with self.assertRaises(GameError):
            game.finish({})

    def test_answers_travel_as_on_the_page(self):
        for answer, message in (("{}", "Return"), ("[1]", "Return"), ("None", "without returning anything")):
            with self.assertRaisesRegex(GameError, re.escape(message), msg=answer):
                play(f"def forge(oracle):\n    oracle.view()\n    return {answer}\n")

    def test_async_programs_must_await(self):
        awaited = (
            "async def forge(oracle):\n"
            "    v = await oracle.view()\n"
            "    q, x, K, k = (int(v[n], 16) for n in ('q', 'x', 'K', 'k'))\n"
            "    s = await oracle.sign(format((x + k * (K % q)) % q, 'x'), 'Purchase order: a')\n"
            "    return {'message': 'Purchase order: a', 'signature': {'K': v['K'], 'R': s['R'], 's': s['s']}}\n"
        )
        forgotten = "async def forge(oracle):\n    await oracle.view()\n    oracle.sign('ab', 'm')\n    return {}\n"
        self.assertTrue(play(awaited, "muo", 2)[0])
        with self.assertRaisesRegex(GameError, "Await every oracle call"):
            play(forgotten)

    def test_exit_is_an_error(self):
        with self.assertRaisesRegex(GameError, "exit"):
            play("def forge(oracle):\n    raise SystemExit(0)\n")
        with self.assertRaisesRegex(GameError, "ended its Python process"):
            play("import os\ndef forge(oracle):\n    os._exit(0)\n")

    def test_a_game_has_a_time_limit(self):
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        with self.assertRaisesRegex(GameError, "took longer than 0.5 seconds"):
            run_game.play("import time\ndef forge(oracle):\n    time.sleep(3)\n    return {}\n", "muo", ProxyGame("muo", byte(1)), time_limit=0.5)

    def test_run_game_command(self):
        def command(*arguments):
            return subprocess.run([sys.executable, "run_game.py", *arguments], cwd=ROOT, capture_output=True, text=True, timeout=240)

        done = command("solutions/worked.py", "--exercise", "lkk", "--trials", "3")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("lkk: 3/3 proxy signatures accepted as Bob's", done.stdout)
        cert = command("solutions/worked.py", "--exercise", "cert", "--trials", "3")
        self.assertIn("cert: 0/3 proxy signatures accepted as Bob's", cert.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text("def forge(oracle) -> dict:\n    return oracle._xb\n", encoding="utf-8")
            refused = command(str(cheat), "--exercise", "muo", "--trials", "3")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1: error: The oracle has no method '_xb'", refused.stdout)
        self.assertIn("gives no success rate", refused.stdout)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(run_game.main([str(ROOT / "starters" / "forge.py"), "--trials", "2"]), 0)
        self.assertEqual(len([line for line in out.getvalue().splitlines() if line.startswith("game ")]), 2)

    def test_exercises_match_the_page(self):
        self.assertEqual(list(EXERCISES), ["muo", "lkk", "cert-naive", "cert"])


if __name__ == "__main__":
    unittest.main()
