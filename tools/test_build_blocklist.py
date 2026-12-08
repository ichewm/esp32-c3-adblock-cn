import pathlib
import subprocess
import sys
import tempfile
import unittest

from build_blocklist import HASH_BYTES, fnv


class BuildBlocklistTests(unittest.TestCase):
    def test_cosmetic_rules_do_not_leak_domains(self):
        # 'domain##selector' cosmetic rules must be skipped entirely — the old
        # split('#') comment heuristic ate '##' and added the bare domain
        # (baidu.com, qq.com, github.com ...) to the blocklist.
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source = root / 'easylist.txt'
            output = root / 'blocklist.bin'
            source.write_text('||ads.example.com^\n'
                              'baidu.com##div.ad\n'
                              'example.org#@#.ad\n'
                              'tmall.com#?#.popup\n'
                              '# plain hosts comment\n', encoding='utf-8')

            subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name('build_blocklist.py')),
                            str(output), str(source)], check=True, capture_output=True, text=True)

            data = output.read_bytes()
            hashes = {int.from_bytes(data[i:i + HASH_BYTES], 'little')
                      for i in range(0, len(data), HASH_BYTES)}
            self.assertEqual(hashes, {fnv(domain.encode()) for domain in ('ads.example.com',)})

    def test_hosts_line_includes_every_domain(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source = root / 'hosts'
            output = root / 'blocklist.bin'
            source.write_text('0.0.0.0 ads.example.com tracker.example.com # comment\n'
                              '127.0.0.1 metrics.example.com\n', encoding='utf-8')

            subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name('build_blocklist.py')),
                            str(output), str(source)], check=True, capture_output=True, text=True)

            data = output.read_bytes()
            hashes = {int.from_bytes(data[i:i + HASH_BYTES], 'little')
                      for i in range(0, len(data), HASH_BYTES)}
            expected = {fnv(domain.encode()) for domain in
                        ('ads.example.com', 'tracker.example.com', 'metrics.example.com')}
            self.assertEqual(hashes, expected)


    def _build(self, source_text, *extra_args):
        """Build from one inline source; return the set of hashes and stderr."""
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source = root / 'list.txt'
            output = root / 'blocklist.bin'
            source.write_text(source_text, encoding='utf-8')
            proc = subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name('build_blocklist.py')),
                                   str(output), str(source), *extra_args],
                                  check=True, capture_output=True, text=True)
            data = output.read_bytes()
            hashes = {int.from_bytes(data[i:i + HASH_BYTES], 'little')
                      for i in range(0, len(data), HASH_BYTES)}
            return hashes, proc.stderr

    def test_third_party_rules_skipped_by_default(self):
        hashes, _ = self._build('||tanx.com^$third-party\n||ads.example.com^\n')
        self.assertEqual(hashes, {fnv(b'ads.example.com')})

    def test_promote_third_party_blocks_apex(self):
        # $third-party alone, or with a domain= exception list, has no first-party
        # use -> safe to block at DNS level once requested.
        hashes, stderr = self._build('||tanx.com^$third-party\n'
                                     '||mediav.com^$third-party,domain=~dev.360.cn|~g.360.cn\n',
                                     '--promote-third-party')
        self.assertEqual(hashes, {fnv(b'tanx.com'), fnv(b'mediav.com')})
        self.assertIn('promoted         : 2', stderr)

    def test_promote_third_party_keeps_type_narrowed_rules_out(self):
        # Other modifiers narrow by resource TYPE: the host also serves wanted
        # resources, so it must stay out even with the flag on.
        hashes, _ = self._build('||cdn.example.com^$third-party,script\n'
                                '||ads.example.com^$image,third-party\n'
                                '||tracker.example.com^$third-party\n',
                                '--promote-third-party')
        self.assertEqual(hashes, {fnv(b'tracker.example.com')})

    def test_promote_third_party_respects_exception_rules(self):
        # '@@||x^$third-party' is an allow rule: under-block rather than over-block.
        hashes, stderr = self._build('||dual.example.com^\n@@||dual.example.com^$third-party\n'
                                    '||ads.example.com^$third-party\n',
                                    '--promote-third-party')
        self.assertEqual(hashes, {fnv(b'ads.example.com')})

    def test_unknown_option_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source = root / 'list.txt'; source.write_text('||ads.example.com^\n', encoding='utf-8')
            proc = subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name('build_blocklist.py')),
                                   str(root / 'out.bin'), str(source), '--bogus'],
                                  capture_output=True, text=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn('unknown option', proc.stderr)


if __name__ == '__main__':
    unittest.main()
