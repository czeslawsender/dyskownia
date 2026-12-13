"""Tests of merdos-tools.py, the MER-DOS image tool.

    python3 test_merdos_tools.py

They build their own disk images in a temporary directory and leave
nothing behind."""

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE / "merdos-tools.py"         # the program beside this file ...
if not TOOL.is_file():                  # ... or kept in a source tree
    TOOL = next((HERE.parent / "src").rglob("merdos_tools.py"))
LAUNCHER = HERE.parent / "merdos-tools.py"  # a starter above a source tree

sys.dont_write_bytecode = True           # leave nothing beside the program
_spec = importlib.util.spec_from_file_location("merdos_tools_under_test", TOOL)
merdos = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = merdos
_spec.loader.exec_module(merdos)


def entry(attr, last, name, ext, count, *extents):
    raw = bytes([attr, 0, 0, last, 0]) + name.ljust(8) + ext.ljust(3) \
        + bytes([0x96, 0x42, 0x96, 0x42, count & 255, count >> 8])
    return raw + bytes(extents) + b"\xff" * (10 - len(extents))


def image(extra=(), table=None):
    """720 sectors; sector n is filled with the byte n % 251, except the
    directory. Files: SYS0/SYS (rows 5..19), GRZANIE/BAS (20..22 of the
    granule 20..24), TWO (45..49 and 60..61 of 60..64), DIR/SYS (the
    directory itself, 170..179), plus *extra*."""
    data = bytearray()
    for n in range(720):
        data += bytes([n % 251]) * 256
    data[5 * 256:5 * 256 + 4] = bytes([0x02, 0x02, 0x00, 0x4E])  # SYS0: a
    rows = [entry(0x5F, 0, b"SYS0", b"SYS", 15, 0x00, 0x22),    # program
            entry(0x10, 0x17, b"GRZANIE", b"BAS", 3, 0x02, 0x00),
            entry(0x00, 0, b"OLD", b"BAS", 1, 0x05, 0x00),      # not in use
            entry(0x10, 0x00, b"TWO", b"", 7, 0x04, 0x20, 0x06, 0x00),
            entry(0x5D, 0, b"DIR", b"SYS", 10, 0x11, 0x01)]
    rows += list(extra)
    data[170 * 256:180 * 256] = bytes(10 * 256)
    data[172 * 256:172 * 256 + 32 * len(rows)] = b"".join(rows)
    for number, raw in enumerate(rows):         # the hash table, row 171
        if raw[0] & 0x10 and not raw[0] & 0x80:
            slot = (number % 8) << 5 | number // 8
            data[171 * 256 + slot] = 0x2C if raw[5:16] == \
                b"DIR     SYS" else merdos.name_hash(raw[5:16])
    used = table if table is not None else {0: 2, 1: 3, 2: 1, 4: 2, 6: 1, 17: 3}
    for track, bits in used.items():
        data[170 * 256 + track] = bits
    # as on the real disks: a code byte (42 = "B") right before the name
    data[170 * 256 + 0xCE:170 * 256 + 0xE6] = b"\xe0BMER-DOS 94/03/09PL/CMD"
    data[170 * 256 + 0xE6] = 0x0D
    return bytes(data)


class DiskTest(unittest.TestCase):
    def test_files_sizes_and_places(self):
        disk = merdos.Disk(image())
        self.assertEqual([(f.name, f.size, f.sectors, f.system) for f in disk.files],
                         [("SYS0/SYS", 3840, 15, True),
                          ("GRZANIE/BAS", 2 * 256 + 0x17, 3, False),
                          ("TWO", 7 * 256, 7, False),
                          ("DIR/SYS", 2560, 10, True)])
        self.assertEqual(disk.find("grzanie.bas").rows, [20, 21, 22])
        self.assertEqual(disk.find("TWO").rows, [45, 46, 47, 48, 49, 60, 61])
        self.assertEqual(disk.find("TWO").allocated[-3:], [62, 63, 64])
        self.assertEqual(disk.content(disk.find("GRZANIE/BAS")),
                         bytes([20]) * 256 + bytes([21]) * 256 + bytes([22]) * 0x17)
        self.assertEqual(disk.label(), ("MER-DOS", "94/03/09", "PL/CMD"))
        self.assertEqual(merdos.position(170), "9/9")
        self.assertEqual(merdos.position(0), "0/1")
        with self.assertRaises(KeyError):
            disk.find("NOPE")

    def test_hash_and_password_codes_as_on_the_real_disks(self):
        # values read from two MER-DOS 2.1 disks
        for name, value in ((b"BOOT    SYS", 0xA2), (b"SYS0    SYS", 0x2E),
                            (b"FORLIB  REL", 0xCA), (b"D          ", 0x1D),
                            (b"DIR     SYS", 0xC4)):
            self.assertEqual(merdos.name_hash(name), value)
        self.assertEqual(merdos.password_code("PASSWORD"), 0x42E0)
        self.assertEqual(merdos.password_code("password"), 0x42E0)
        self.assertEqual(merdos.password_code(""), merdos.NO_PASSWORD)

    def test_slots_and_flags(self):
        locked = entry(0x18, 0, b"PROBA", b"", 1, 0x1A, 0x20)
        locked = locked[:16] + bytes([0x8F, 0x31, 0x8F, 0x31]) + locked[20:]
        disk = merdos.Disk(image(extra=[locked], table={
            0: 2, 1: 3, 2: 1, 4: 2, 6: 1, 17: 3, 0x1A: 2}))
        self.assertEqual([f.slot for f in disk.files],
                         [0x00, 0x20, 0x60, 0x80, 0xA0])
        self.assertEqual([f.flags for f in disk.files],
                         ["si-7", "----", "----", "si-5", "-ip-"])
        self.assertEqual(disk.check(), [])

    def test_hash_table_is_checked(self):
        data = bytearray(image())
        data[171 * 256 + 0x20] ^= 0xFF      # GRZANIE/BAS
        data[171 * 256 + 0x47] = 0x55       # a free entry
        findings = merdos.Disk(bytes(data)).check()
        self.assertEqual(len(findings), 2, findings)
        self.assertIn("GRZANIE/BAS: hash table holds", findings[0])
        self.assertIn("for the free entry 2 of sector 9/18", findings[1])
        data = bytearray(image())
        data[171 * 256 + 0x80] = 0xC4       # DIR/SYS with the hash of its name
        self.assertEqual(merdos.Disk(bytes(data)).check(), [])

    def test_inner_structure_of_programs_and_basic(self):
        block = bytes([0x01, 0x82, 0x00, 0x52]) + bytes([0xC9]) * 0x80  # at 5200
        program = bytes([0x05, 0x02, 0x41, 0x42]) + block * 3 \
            + bytes([0x02, 0x02, 0x00, 0x52])
        self.assertEqual(merdos.walk_program(program),
                         (True, "program of 3 blocks, start address 5200",
                          4 + 3 * 132))
        self.assertEqual(merdos.walk_program(program[:200] + b"\x77"
                                             + program[201:])[0], True)
        torn = program[:132] + program[140:]        # eight bytes lost
        sound, text, where = merdos.walk_program(torn)
        self.assertFalse(sound)
        self.assertIn("after 1 blocks", text)
        long_block = bytes([0x01, 0x02, 0x00, 0x60]) + bytes(256)
        self.assertTrue(merdos.walk_program(
            long_block + bytes([0x02, 0x02, 0x00, 0x60]))[0])
        basic = b"\xff" + bytes([0x00, 0x69, 10, 0]) + b"\x8f HI\x00" \
            + bytes([0x06, 0x69, 20, 0]) + b"\x80\x00" + b"\x00\x00\x00"
        self.assertEqual(merdos.walk_basic(basic),
                         (True, "BASIC program of 2 lines", 16))
        self.assertFalse(merdos.walk_basic(basic[:14] + b"XX" + basic[14:])[0])
        self.assertFalse(merdos.walk_basic(basic[:-3])[0])

    def test_check_walks_the_files(self):
        data = bytearray(image())
        program = bytes([0x01, 0xFE, 0x00, 0x52]) + bytes(0xFC)   # one sector
        body = program * 6 + bytes([0x02, 0x02, 0x00, 0x52])
        data[45 * 256:45 * 256 + 5 * 256] = body[:5 * 256]        # TWO: 45..49
        data[60 * 256:60 * 256 + len(body) - 5 * 256] = body[5 * 256:]
        renamed = bytes(data[172 * 256 + 96:172 * 256 + 128])
        self.assertEqual(renamed[5:8], b"TWO")
        data[172 * 256 + 96 + 13:172 * 256 + 96 + 16] = b"CMD"
        data[171 * 256 + 0x60] = merdos.name_hash(b"TWO     CMD")
        disk = merdos.Disk(bytes(data))
        self.assertEqual(disk.check(), [])
        self.assertEqual(disk.find("TWO/CMD").notes,
                         ["program of 6 blocks, start address 5200"])
        torn = bytearray(data)          # the second sector is not a record
        torn[46 * 256] = 0x77
        found = merdos.Disk(bytes(torn)).check()
        self.assertEqual(len(found), 1, found)
        self.assertIn("TWO/CMD: load records", found[0])
        self.assertIn("(sector 2/11)", found[0])

    def test_a_sound_disk_has_no_findings(self):
        disk = merdos.Disk(image())
        self.assertEqual(disk.check(), [])
        self.assertEqual(disk.find("TWO").notes, [])
        self.assertEqual(len(disk.free_rows()), 720 - 5 * 8)

    def test_findings(self):
        extra = [entry(0x10, 0, b"CLASH", b"CMD", 5, 0x02, 0x00),   # GRZANIE's
                 entry(0x10, 0, b"SHORT", b"", 9, 0x08, 0x00),      # 9 > 5
                 entry(0x10, 0, b"LONG", b"", 2, 0x0A, 0x01),       # spare
                 entry(0x10, 0, b"MORE", b"", 5, 0x0C, 0x00, 0xFE, 0x21),
                 entry(0x10, 0, b"FAR", b"", 5, 0x50, 0x00)]        # row 800
        table = {0: 2, 1: 3, 2: 1, 4: 2, 6: 1, 17: 3, 8: 1, 10: 3, 12: 1,
                 30: 2}                                             # 30: lost
        disk = merdos.Disk(image(extra, table))
        found = disk.check(bad={21, 300})
        text = "\n".join(found)
        self.assertIn("GRZANIE/BAS and CLASH/CMD share 5 sectors (1/3..1/7)", text)
        self.assertIn("SHORT: says 9 sectors but its extents hold 5", text)
        self.assertIn("MORE: points to a continuation entry, which is not "
                      "followed", text)
        self.assertIn("FAR: 5 sectors lie beyond the end of the image", text)
        self.assertIn("GRZANIE/BAS: unreadable sectors inside the file: 1/4", text)
        self.assertIn("unreadable sectors outside every file: 16/13", text)
        self.assertIn("5 sectors are marked in use in the allocation table "
                      "but belong to no file (first: 16/18)", text)
        self.assertIn("belong to files but are free in the allocation table",
                      text)
        self.assertEqual(disk.find("LONG").notes, ["1 spare granule at its end"])
        self.assertEqual(disk.find("LONG").problems, [])

    def test_not_a_mer_dos_image(self):
        for data in (bytes(1000), bytes(720 * 256),
                     image([b"\x10" + bytes(4) + b"\x01\x02" + bytes(25)])):
            with self.assertRaises(merdos.NotMerDos):
                merdos.Disk(data)

    def test_parse_bad(self):
        self.assertEqual(merdos.parse_bad("1/6, 7/17,153"), {23, 142, 153})
        self.assertEqual(merdos.parse_bad(""), set())
        with self.assertRaises(ValueError):
            merdos.parse_bad("1/19")


class CommandTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.image = self.root / "disk two.img"
        self.image.write_bytes(image())
        self.before = self.image.read_bytes()
        self.old = os.getcwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, self.old)

    def run_tool(self, *argv):
        lines = []
        code = merdos.main(list(argv), out=lines.append)
        self.assertEqual(self.image.read_bytes(), self.before)  # only read
        return code, "\n".join(lines)

    def test_info_and_list(self):
        code, text = self.run_tool("info", str(self.image))
        self.assertEqual(code, 0)
        self.assertIn("720 sectors of 256 bytes (40 tracks of 18 on the disk)", text)
        self.assertIn("disk name: MER-DOS, date 94/03/09, start-up command "
                      "field: PL/CMD", text)
        self.assertIn('version byte: 00; disk password code: 42E0 (that of '
                      '"PASSWORD")', text)
        self.assertIn("directory: logical track 17 = disk 9/9..9/18", text)
        self.assertIn("files: 4 (2 system, 2 other)", text)
        code, text = self.run_tool("list", str(self.image))
        self.assertEqual(code, 0)
        self.assertIn("GRZANIE/BAS       535    3    10 ----  binary 1/3..1/7", text)
        self.assertIn("TWO              1792    7    10 ----  text   2/10..2/14, "
                      "3/7..3/11", text)
        self.assertIn("SYS0/SYS         3840   15    5f si-7  system 0/6..1/2", text)

    def test_check_exit_code_tells(self):
        self.assertEqual(self.run_tool("check", str(self.image))[0], 0)
        code, text = self.run_tool("check", str(self.image), "--bad", "1/4")
        self.assertEqual(code, 1)
        self.assertIn("GRZANIE/BAS   PROBLEM, 3 sectors in 1 piece: unreadable "
                      "sectors inside the file: 1/4", text)
        self.assertIn("TWO           ok, 7 sectors in 2 pieces", text)
        self.assertIn("4 files checked, 1 finding", text)

    def test_extract_all_named_again_and_conflict(self):
        code, text = self.run_tool("extract", str(self.image))
        target = self.root / "disk two-files"       # in the working directory
        self.assertEqual(code, 0)
        self.assertEqual(sorted(p.name for p in target.iterdir()),
                         ["DIR.SYS", "GRZANIE.BAS", "SYS0.SYS", "TWO"])
        self.assertEqual(len((target / "GRZANIE.BAS").read_bytes()), 535)
        self.assertIn("written", text)
        code, text = self.run_tool("extract", str(self.image))     # again
        self.assertEqual(code, 0)
        self.assertEqual(text.count("already there"), 4)
        (target / "TWO").write_bytes(b"something else")
        code, text = self.run_tool("extract", str(self.image), "two",
                                   "grzanie.bas")
        self.assertEqual(code, 1)
        self.assertIn("EXISTS WITH OTHER CONTENT, not written", text)
        self.assertEqual((target / "TWO").read_bytes(), b"something else")
        code, text = self.run_tool("extract", str(self.image), "TWO",
                                   "--to", "out/x")
        self.assertEqual(code, 0)
        self.assertEqual(len((self.root / "out/x/TWO").read_bytes()), 7 * 256)
        code, text = self.run_tool("extract", str(self.image), "NOPE")
        self.assertEqual((code, text), (2, "no such file on the disk: NOPE"))

    def test_free(self):
        code, text = self.run_tool("free", str(self.image), "--to", "free.bin")
        self.assertEqual(code, 0)
        self.assertIn("680 free sectors", text)
        self.assertIn("  0/1..0/5  5 sectors", text)
        self.assertEqual(len((self.root / "free.bin").read_bytes()), 680 * 256)

    def test_errors_are_said_plainly(self):
        (self.root / "empty.img").write_bytes(bytes(720 * 256))
        lines = []
        self.assertEqual(merdos.main(["list", "empty.img"], out=lines.append), 2)
        self.assertIn("no directory entry in use", lines[0])
        lines = []
        self.assertEqual(merdos.main(["list", "missing.img"], out=lines.append), 2)
        self.assertIn("cannot read missing.img", lines[0])

    def test_the_file_runs_alone_and_through_the_launcher(self):
        alone = self.root / "elsewhere"
        alone.mkdir()
        shutil.copy(TOOL, alone / "merdos-tools.py")
        commands = [[sys.executable, str(alone / "merdos-tools.py")]]
        if LAUNCHER.is_file() and (HERE.parent / "src").is_dir():
            commands.append([sys.executable, str(LAUNCHER)])
        for command in commands:
            done = subprocess.run(command + ["list", str(self.image)],
                                  capture_output=True, text=True, cwd=self.root)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("4 files, 8727 bytes", done.stdout)
        done = subprocess.run(commands[0] + ["--version"], capture_output=True,
                              text=True, cwd=self.root)
        self.assertEqual(done.stdout.strip(),
                         "merdos-tools " + merdos.VERSION)
        done = subprocess.run(commands[0] + ["about"], capture_output=True,
                              text=True, cwd=self.root)
        self.assertEqual(done.returncode, 0)
        for text in ("Maciej Grzeszczuk (krap@fhkd.pl)", "Fable 5.2",
                     "Krzysztof Kuc", "Przemyslaw Wegrzyn",
                     "https://github.com/codepainters/sedno"):
            self.assertIn(text, done.stdout)
            self.assertIn(text, merdos.__doc__)


def hexes(text):
    return bytes.fromhex(text.replace("|", " "))


class WriteTest(unittest.TestCase):
    """The image in memory: new disks, new files, deleted files."""

    def test_names(self):
        self.assertEqual(merdos.raw_name("grzanie.bas"), b"GRZANIE BAS")
        self.assertEqual(merdos.raw_name("G"), b"G          ")
        self.assertEqual(merdos.shown(b"SYS0    SYS"), "SYS0/SYS")
        self.assertEqual(merdos.shown(b"TWO        "), "TWO")
        for bad in ("", "1ST", "TOOLONGNAME", "A.BASIC", "A B", "A/1X",
                    "A.B.C", "ZOLC\u0141"):
            with self.assertRaises(merdos.Refused, msg=bad):
                merdos.raw_name(bad)

    def test_a_new_disk_is_as_the_system_leaves_one(self):
        data = bytes(merdos.blank(date="88/02/15", auto="dir"))
        self.assertEqual(len(data), 720 * 256)
        disk = merdos.Disk(data)
        self.assertEqual(disk.check(), [])
        self.assertEqual(disk.label(), ("MER-DOS", "88/02/15", "DIR"))
        self.assertEqual([f.name for f in disk.files], ["BOOT/SYS", "DIR/SYS"])
        self.assertEqual(len(disk.free_rows()), 720 - 5 - 10)
        table = disk.sector(170)
        self.assertEqual(table[:0x60], b"\xfd" + b"\xfc" * 16 + b"\xff"
                         + b"\xfc" * 54 + b"\xff" * 24)
        self.assertEqual(table[0x60:0xCB], b"\xfc" * 72 + b"\xff" * 35)
        self.assertEqual(table[0xCB:0xE0], hexes("21 00 00 E0 42")
                         + b"MER-DOS 88/02/15")
        self.assertEqual(table[0xE0:], b"DIR\r" + bytes(28))
        # the two entries every disk has, byte for byte as on the disks seen
        self.assertEqual(disk.sector(172)[:32], hexes(
            "5E 00 00 00 00") + b"BOOT    SYS" + hexes(
            "60 7F 1F B2 05 00 | 00 00 | FF FF 00 00 00 00 00 00"))
        self.assertEqual(disk.sector(173)[:32], hexes(
            "5D 00 00 00 00") + b"DIR     SYS" + hexes(
            "A7 1D F9 E5 0A 00 | 11 01 | FF FF 00 00 00 00 00 00"))
        hits = disk.sector(171)
        self.assertEqual((hits[0], hits[1]), (merdos.name_hash(b"BOOT    SYS"),
                                              0x2C))
        self.assertEqual(sum(1 for byte in hits if byte), 2)
        self.assertEqual(disk.sector(0), hexes("00 FE 11") + bytes(253))
        self.assertEqual(disk.sector(1), b"\xe5" * 256)     # never written
        self.assertEqual(disk.sector(719), b"\xe5" * 256)
        self.assertEqual(disk.sector(174), bytes(256))      # free entries

    def test_what_a_new_disk_refuses(self):
        for wrong in (dict(date="1988-02-15"), dict(name="NINECHARS"),
                      dict(auto="X" * 32), dict(name="Z\u0141"),
                      dict(boot=bytes(5 * 256 + 1))):
            with self.assertRaises(merdos.Refused, msg=str(wrong)[:40]):
                merdos.blank(**wrong)

    def test_system_files_go_to_their_places(self):
        editor = merdos.Editor(bytes(merdos.blank(boot=b"\x00\xfe\x11boot")))
        self.assertEqual(editor.disk().sector(0)[:7], b"\x00\xfe\x11boot")
        for number in "0123456":
            editor.put(merdos.raw_name("SYS%s/SYS" % number),
                       bytes([0x02, 0x02, 0x00, 0x4E]) + bytes(1276))
        disk = editor.disk()
        self.assertEqual(disk.check(), [])
        self.assertEqual(disk.sector(174)[:32], hexes(
            "5F 00 00 00 00") + b"SYS0    SYS" + hexes(
            "EB 29 21 0E 05 00 | 00 22 | FF FF FF FF FF FF FF FF"))
        places = {f.name: ("%02X" % f.slot, f.extents[0].track,
                           f.extents[0].granule, f.extents[0].count)
                  for f in disk.files}
        self.assertEqual(places, {
            "BOOT/SYS": ("00", 0, 0, 1), "DIR/SYS": ("01", 17, 0, 2),
            "SYS0/SYS": ("02", 0, 1, 3), "SYS1/SYS": ("03", 16, 0, 1),
            "SYS2/SYS": ("04", 16, 1, 1), "SYS3/SYS": ("05", 18, 0, 1),
            "SYS4/SYS": ("06", 18, 1, 1), "SYS5/SYS": ("07", 19, 0, 1),
            "SYS6/SYS": ("20", 19, 1, 3)})
        self.assertTrue(all(f.system for f in disk.files))
        with self.assertRaises(merdos.Refused):         # one sector too many
            merdos.Editor(bytes(merdos.blank())).put(
                merdos.raw_name("SYS1/SYS"), bytes(5 * 256 + 1))
        with self.assertRaises(merdos.Refused):         # its place is taken
            editor.put(merdos.raw_name("SYS1/SYS"), b"x")
        with self.assertRaises(merdos.Refused):
            editor.put(merdos.raw_name("DIR/SYS"), b"x")

    def test_an_ordinary_file(self):
        editor = merdos.Editor(bytes(merdos.blank()))
        content = bytes(range(256)) * 5 + b"tail"       # 6 sectors, 4 bytes
        item = editor.put(merdos.raw_name("proba.bas"), content)
        disk = editor.disk()
        self.assertEqual(disk.check(), [])
        self.assertEqual(disk.content(disk.find("PROBA/BAS")), content)
        self.assertEqual((item.slot, item.sectors, item.size, item.system),
                         (0x40, 6, len(content), False))
        # third entry of the first directory sector; two granules behind
        # BOOT/SYS: the smallest free stretch that holds them
        self.assertEqual(disk.sector(172)[64:96], hexes(
            "10 00 00 04 00") + b"PROBA   BAS" + hexes(
            "96 42 96 42 06 00 | 00 21 | FF FF FF FF FF FF FF FF"))
        self.assertEqual(disk.sector(171)[0x40],
                         merdos.name_hash(b"PROBA   BAS"))
        self.assertEqual(disk.sector(170)[:2], b"\xff\xfd")
        self.assertEqual(disk.sector(10)[4:], bytes(252))   # padded with 00
        self.assertEqual(len(disk.free_rows()), 705 - 10)

    def test_ordinary_files_leave_the_system_entries_alone(self):
        editor = merdos.Editor(bytes(merdos.blank()))
        for n in range(merdos.ORDINARY_ENTRIES):
            editor.put(merdos.raw_name("F%d" % n), b"x")
        self.assertEqual(merdos.ORDINARY_ENTRIES, 48)
        self.assertEqual({f.slot >> 5 for f in editor.disk().files
                          if not f.system}, {2, 3, 4, 5, 6, 7})
        with self.assertRaises(merdos.Refused) as full:
            editor.put(merdos.raw_name("ONEMORE"), b"x")
        self.assertIn("the directory is full", str(full.exception))
        self.assertEqual(editor.disk().check(), [])

    def test_a_file_in_pieces_and_one_in_too_many(self):
        editor = merdos.Editor(bytes(merdos.blank()))
        names = []                      # 41 files of one granule each ...
        while len(editor.free_granules()) > 100:
            names.append("G%d" % len(names))
            editor.put(merdos.raw_name(names[-1]), bytes(5 * 256))
        item = editor.put(merdos.raw_name("LONG"), bytes(100 * 5 * 256))
        self.assertEqual([e.count for e in item.extents], [32, 32, 32, 4])
        self.assertEqual(editor.free_granules(), [])
        for name in names[0:6:2]:       # ... three of them make room again
            editor.remove(editor.disk().find(name))
        item = editor.put(merdos.raw_name("THREE"), bytes(3 * 5 * 256 - 9))
        self.assertEqual([(e.track, e.granule, e.count) for e in item.extents],
                         [(0, 1, 1), (1, 1, 1), (2, 1, 1)])
        self.assertEqual(editor.disk().content(item), bytes(3 * 5 * 256 - 9))
        self.assertEqual(editor.disk().check(), [])
        for name in names[6:14:2]:      # seven single granules are free
            editor.remove(editor.disk().find(name))
        editor.remove(editor.disk().find("THREE"))
        kept = bytes(editor.data)
        with self.assertRaises(merdos.Refused) as many:
            editor.put(merdos.raw_name("SEVEN"), bytes(7 * 5 * 256))
        self.assertEqual(str(many.exception), "SEVEN does not fit: the free "
                         "space is in too many pieces (it would take 7, an "
                         "entry holds 4)")
        with self.assertRaises(merdos.Refused) as much:
            editor.put(merdos.raw_name("ALL"), bytes(720 * 256))
        self.assertEqual(str(much.exception), "ALL does not fit: it needs "
                         "720 sectors, 35 are free")
        self.assertEqual(bytes(editor.data), kept)      # refused = untouched
        editor.put(merdos.raw_name("FOUR"), bytes(4 * 5 * 256))
        self.assertEqual(editor.disk().check(), [])

    def test_delete_gives_back_entry_hash_and_granules(self):
        start = bytes(merdos.blank())
        editor = merdos.Editor(start)
        editor.put(merdos.raw_name("A"), b"a" * 3000)
        editor.put(merdos.raw_name("B"), b"b" * 300)
        editor.remove(editor.disk().find("A"))
        disk = editor.disk()
        self.assertEqual(disk.check(), [])
        self.assertEqual([f.name for f in disk.files if not f.system], ["B"])
        self.assertEqual(disk.sector(5)[:4], b"aaaa")   # content stays
        editor.remove(editor.disk().find("B"))
        self.assertEqual(bytes(editor.data[170 * 256:180 * 256]),
                         start[170 * 256:180 * 256])    # directory as new
        for name in ("BOOT/SYS", "DIR/SYS"):
            with self.assertRaises(merdos.Refused):
                editor.remove(editor.disk().find(name))

    def test_a_shared_granule_is_not_freed(self):
        shared = entry(0x10, 0, b"ALSO", b"", 5, 0x02, 0x00)    # as GRZANIE
        editor = merdos.Editor(image(extra=[shared]))
        editor.remove(editor.disk().find("GRZANIE/BAS"))
        self.assertEqual(editor.disk().sector(170)[2], 1)       # still used
        editor.remove(editor.disk().find("ALSO"))
        self.assertEqual(editor.disk().sector(170)[2], 0)


class ChangeCommandTest(unittest.TestCase):
    """add, delete, create: what is written, and when nothing is."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.image = self.root / "disk.img"
        self.image.write_bytes(image())
        self.old = os.getcwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, self.old)

    def run_tool(self, *argv):
        lines = []
        code = merdos.main(list(argv), out=lines.append)
        return code, "\n".join(lines)

    def disk(self, name="disk.img"):
        return merdos.Disk((self.root / name).read_bytes())

    def test_add_again_and_replace(self):
        (self.root / "nowy.bas").write_bytes(b"\xff" + bytes(700))
        (self.root / "list.txt").write_bytes(b"HELLO\r")
        code, text = self.run_tool("add", "disk.img", "nowy.bas", "list.txt")
        self.assertEqual(code, 0, text)
        self.assertIn("NOWY/BAS          701 bytes  added, 3 sectors in 1 piece",
                      text)
        self.assertIn("image changed: disk.img", text)
        self.assertIn("670 sectors free", text)
        self.assertEqual(self.disk().check(), [])
        self.assertEqual(self.disk().content(self.disk().find("LIST/TXT")),
                         b"HELLO\r")
        self.assertEqual([p.name for p in self.root.glob("*.part")], [])
        changed = self.image.read_bytes()
        code, text = self.run_tool("add", "disk.img", "nowy.bas", "list.txt")
        self.assertEqual(code, 0)                       # again: nothing to do
        self.assertEqual(text.count("already there"), 2)
        self.assertIn("nothing to do; image not changed", text)
        self.assertEqual(self.image.read_bytes(), changed)
        (self.root / "list.txt").write_bytes(b"OTHER TEXT\r")
        code, text = self.run_tool("add", "disk.img", "list.txt")
        self.assertEqual(code, 2)
        self.assertIn("LIST/TXT is on the disk with other content; --replace",
                      text)
        self.assertIn("Nothing was written.", text)
        self.assertEqual(self.image.read_bytes(), changed)
        code, text = self.run_tool("add", "disk.img", "list.txt", "--replace")
        self.assertEqual(code, 0)
        self.assertIn("LIST/TXT           11 bytes  replaced", text)
        self.assertEqual(self.disk().content(self.disk().find("LIST/TXT")),
                         b"OTHER TEXT\r")
        self.assertEqual(len(self.disk().files), 6)

    def test_add_under_another_name_and_to_a_new_image(self):
        (self.root / "long host name.data").write_bytes(b"12345")
        before = self.image.read_bytes()
        code, text = self.run_tool("add", "disk.img", "long host name.data")
        self.assertEqual(code, 2)
        self.assertIn("not a MER-DOS file name", text)
        code, text = self.run_tool("add", "disk.img", "long host name.data",
                                   "--as", "dane/dat", "--to", "new.img")
        self.assertEqual(code, 0, text)
        self.assertIn("changed image: new.img  written", text)
        self.assertEqual(self.image.read_bytes(), before)       # left alone
        self.assertEqual(self.disk("new.img").find("DANE/DAT").size, 5)
        code, text = self.run_tool("add", "disk.img", "long host name.data",
                                   "--as", "dane/dat", "--to", "new.img")
        self.assertEqual(code, 0)
        self.assertIn("new.img  already there", text)
        (self.root / "b.txt").write_bytes(b"b")
        code, text = self.run_tool("add", "disk.img", "b.txt", "--to", "new.img")
        self.assertEqual(code, 1)
        self.assertIn("EXISTS WITH OTHER CONTENT, not written", text)
        code, text = self.run_tool("add", "disk.img", "b.txt",
                                   "long host name.data", "--as", "X")
        self.assertEqual(code, 2)
        self.assertIn("--as names one file", text)

    def test_all_or_nothing(self):
        (self.root / "small.txt").write_bytes(b"s")
        (self.root / "huge.bin").write_bytes(bytes(700 * 256))
        before = self.image.read_bytes()
        code, text = self.run_tool("add", "disk.img", "small.txt", "huge.bin")
        self.assertEqual(code, 2)
        self.assertEqual(text, "disk.img: HUGE/BIN does not fit: it needs 700 "
                         "sectors, 675 are free\nNothing was written.")
        self.assertEqual(self.image.read_bytes(), before)
        code, text = self.run_tool("add", "disk.img", "absent.txt")
        self.assertEqual(code, 2)
        self.assertIn("cannot read absent.txt", text)
        code, text = self.run_tool("delete", "disk.img", "TWO", "DIR/SYS")
        self.assertEqual(code, 2)
        self.assertEqual(text, "disk.img: DIR/SYS is part of every disk and "
                         "cannot be deleted\nNothing was written.")
        self.assertEqual(self.image.read_bytes(), before)

    def test_delete(self):
        code, text = self.run_tool("delete", "disk.img", "grzanie.bas", "NOPE")
        self.assertEqual(code, 0, text)
        self.assertIn("GRZANIE/BAS       535 bytes  deleted, 5 sectors free "
                      "again", text)
        self.assertIn("NOPE          not on the disk", text)
        self.assertIn("685 sectors free", text)
        self.assertEqual([f.name for f in self.disk().files],
                         ["SYS0/SYS", "TWO", "DIR/SYS"])
        self.assertEqual(self.disk().check(), [])
        self.assertEqual(self.disk().sector(20), bytes([20]) * 256)  # content
        code, text = self.run_tool("delete", "disk.img", "grzanie.bas")
        self.assertEqual(code, 0)                       # again: nothing to do
        self.assertIn("nothing to do; image not changed", text)

    def test_a_damaged_image_is_changed_only_on_request(self):
        self.image.write_bytes(image(table={0: 2, 1: 3, 4: 2, 6: 1, 17: 3}))
        before = self.image.read_bytes()
        code, text = self.run_tool("delete", "disk.img", "TWO")
        self.assertEqual(code, 2)
        self.assertIn("the image has 1 finding (see \"check\"); it is not "
                      "changed. --force changes it all the same.", text)
        self.assertEqual(self.image.read_bytes(), before)
        code, text = self.run_tool("delete", "disk.img", "TWO", "--force")
        self.assertEqual(code, 0, text)
        self.assertEqual(len(self.disk().check()), 1)   # no new finding

    def test_a_write_protected_image(self):
        os.chmod(self.image, 0o444)
        self.addCleanup(os.chmod, self.image, 0o644)
        if os.access(self.image, os.W_OK):
            self.skipTest("this user may write everything")
        code, text = self.run_tool("delete", "disk.img", "TWO")
        self.assertEqual(code, 2)
        self.assertIn("the image is write-protected", text)
        self.assertEqual(self.image.read_bytes(), image())

    def fill(self, names):
        source = self.root / "files"
        source.mkdir(exist_ok=True)
        for name, content in names.items():
            (source / name).write_bytes(content)
        return source

    def test_create_from_a_directory(self):
        program = bytes([0x02, 0x02, 0x00, 0x4E])
        self.fill({"BOOT.SYS": b"\x00\xfe\x11" + bytes(1277),
                   "SYS0.SYS": program + bytes(3836), "DIR.SYS": bytes(2560),
                   "grzanie.bas": b"\xff" + bytes(534), "TWO": b"t" * 1792,
                   ".hidden": b"x"})
        (self.root / "files" / "sub").mkdir()
        code, text = self.run_tool("create", "made.img", "files",
                                   "--name", "praca", "--date", "94/03/09",
                                   "--auto", "basic")
        self.assertEqual(code, 0, text)
        self.assertIn("left out: .hidden: name begins with a dot", text)
        self.assertIn("left out: sub: not a file", text)
        self.assertIn("left out: DIR/SYS: the directory of the new disk is "
                      "written new", text)
        self.assertIn("5 files (3 system, 2 other), 675 sectors free", text)
        self.assertIn("not all system files are among them", text)
        self.assertIn("new image: made.img  written", text)
        disk = self.disk("made.img")
        self.assertEqual(disk.check(), [])
        self.assertEqual(disk.label(), ("PRACA", "94/03/09", "BASIC"))
        self.assertEqual(disk.content(disk.find("TWO")), b"t" * 1792)
        self.assertEqual(disk.find("SYS0/SYS").rows[0], 5)
        self.assertEqual(disk.sector(0)[:3], b"\x00\xfe\x11")
        code, text = self.run_tool("create", "made.img", "files",
                                   "--name", "praca", "--date", "94/03/09",
                                   "--auto", "basic")
        self.assertEqual(code, 0)                       # again: harmless
        self.assertIn("made.img  already there", text)
        code, text = self.run_tool("create", "made.img", "files",
                                   "--date", "94/03/10")
        self.assertEqual(code, 1)
        self.assertIn("EXISTS WITH OTHER CONTENT, not written", text)
        self.assertEqual(self.disk("made.img").label()[1], "94/03/09")

    def test_create_a_disk_for_files_only(self):
        self.fill({"A.TXT": b"a"})
        code, text = self.run_tool("create", "data.img", "files")
        self.assertEqual(code, 0, text)
        self.assertIn("3 files (2 system, 1 other), 700 sectors free", text)
        self.assertIn("no BOOT/SYS among the files", text)
        self.assertEqual(self.disk("data.img").check(), [])

    def test_create_says_when_the_files_do_not_fit(self):
        source = self.fill({"A.BIN": bytes(400 * 256), "B.BIN": bytes(300 * 256),
                            "C.BIN": bytes(6 * 256)})
        code, text = self.run_tool("create", "full.img", "files")
        self.assertEqual(code, 2)
        self.assertEqual(text, "full.img: the files do not fit: they need 710 "
                         "sectors, the disk has 705 free for them\n"
                         "Nothing was written.")
        self.assertFalse((self.root / "full.img").exists())
        (source / "C.BIN").write_bytes(bytes(5 * 256))  # exactly full
        code, text = self.run_tool("create", "full.img", "files")
        self.assertEqual(code, 0, text)
        self.assertIn("0 sectors free", text)
        self.assertEqual(self.disk("full.img").check(), [])
        for name in ("A.BIN", "B.BIN", "C.BIN"):
            (source / name).unlink()
        for n in range(49):
            (source / ("F%d" % n)).write_bytes(b"x")
        code, text = self.run_tool("create", "many.img", "files")
        self.assertEqual(code, 2)
        self.assertIn("the files do not fit: there are 49, and the directory "
                      "has 48 entries for ordinary files", text)

    def test_create_refuses_what_is_not_clear(self):
        source = self.fill({"a.txt": b"1"})
        for name, message in (("A.TXT", "would both be A/TXT"),
                              ("not a name!", "not a MER-DOS file name")):
            extra = source / name
            if extra.exists():                  # a file system without case
                continue
            extra.write_bytes(b"2")
            code, text = self.run_tool("create", "x.img", "files")
            self.assertEqual(code, 2, text)
            self.assertIn(message, text)
            extra.unlink()
        code, text = self.run_tool("create", "x.img", "nowhere")
        self.assertEqual(code, 2)
        self.assertIn("nowhere is not a directory", text)
        self.assertFalse((self.root / "x.img").exists())

    def test_extract_and_create_give_the_same_files(self):
        (self.root / "new.txt").write_bytes(b"line\r" * 100)
        self.run_tool("add", "disk.img", "new.txt")
        self.run_tool("extract", "disk.img", "--to", "files")
        code, text = self.run_tool("create", "again.img", "files")
        self.assertEqual(code, 0, text)
        self.run_tool("extract", "again.img", "--to", "files again")
        for name in ("SYS0.SYS", "GRZANIE.BAS", "TWO", "NEW.TXT"):
            self.assertEqual((self.root / "files again" / name).read_bytes(),
                             (self.root / "files" / name).read_bytes(), name)


if __name__ == "__main__":
    unittest.main()
