#!/usr/bin/env python3
"""merdos-tools: files of MER-DOS 2.1 (Meritum) disk images.

    merdos-tools.py info    IMAGE
    merdos-tools.py list    IMAGE
    merdos-tools.py check   IMAGE [--bad T/S,T/S,...]
    merdos-tools.py extract IMAGE [NAME ...] [--to DIR]
    merdos-tools.py free    IMAGE [--to FILE]
    merdos-tools.py add     IMAGE FILE [FILE ...] [--as NAME] [--replace]
    merdos-tools.py delete  IMAGE NAME [NAME ...]
    merdos-tools.py create  IMAGE DIR [--name N] [--date D] [--auto C]
    merdos-tools.py about

IMAGE is a plain sector image: sectors 1..18 of track 0, then track 1,
and so on, 256 bytes each. The first five commands only read it.

This one file is the whole program. It needs Python 3.8 or newer and
nothing but the standard library. Manual: MANUAL.TXT. Disk format:
FORMAT.TXT. In short:

  * the DOS numbers the sectors of the disk in one row, from 0:
    row = track * 18 + sector - 1;
  * it counts in logical tracks of 10 sectors = 2 granules of 5 sectors;
  * the directory is logical track 17 (rows 170..179): row 170 the
    allocation table, row 171 the hash table, rows 172..179 eight
    sectors of eight 32-byte entries;
  * directory, tables and file formats are those of TRSDOS 2.x for the
    TRS-80 Model I.

Not done: following or writing a continuation entry (the TRSDOS form of
it has not been seen at work on a MER-DOS disk). `check` says so when it
meets one; `add` refuses a file that would need one.

Maintainer:    Maciej Grzeszczuk (krap@fhkd.pl)
Written with:  Fable 5.2
Thanks to:     Krzysztof Kuc, for the diskettes;
               Przemyslaw Wegrzyn, for Sedno, the floppy drive emulator
               for the Meritum (https://github.com/codepainters/sedno)
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

VERSION = "2.0"
ABOUT = """\
merdos-tools %s
Files of MER-DOS 2.1 (Meritum) disk images.

Maintainer:    Maciej Grzeszczuk (krap@fhkd.pl)
Written with:  Fable 5.2
Thanks to:     Krzysztof Kuc, for the diskettes;
               Przemyslaw Wegrzyn, for Sedno, the floppy drive emulator
               for the Meritum (https://github.com/codepainters/sedno)""" % VERSION
SECTOR = 256
PHYSICAL_SECTORS = 18           # per track on the disk
TRACK = 10                      # sectors per logical track of the DOS
GRANULE = 5                     # sectors per granule
GRANULES = TRACK // GRANULE
DIRECTORY_TRACK = 17
TABLE_ROW = DIRECTORY_TRACK * TRACK         # allocation table
HASH_ROW = TABLE_ROW + 1
FIRST_ENTRY_ROW, LAST_ENTRY_ROW = TABLE_ROW + 2, TABLE_ROW + TRACK - 1
ENTRY = 32
IN_USE, SYSTEM, CONTINUATION = 0x10, 0x40, 0x80
INVISIBLE, LEVEL = 0x08, 0x07       # attribute bits; level 0 = no limit
NO_PASSWORD = 0x4296                # code of an empty password
STOCK_PASSWORD = 0x42E0             # code of "PASSWORD"
DIRECTORY_NAME = b"DIR     SYS"
DIRECTORY_HASH = 0x2C               # what the disks hold for DIR/SYS (its
                                    # name gives C4; TRSDOS 2.x does the same)
PRINTABLE = frozenset(range(0x20, 0x7F))

# A whole disk, and what a new one holds (FORMAT.TXT sections 2 and 6).
DISK_ROWS = 720                     # 40 tracks of 18 sectors
DISK_TRACKS = DISK_ROWS // TRACK    # 72 logical tracks
FILLER = 0xE5                       # a sector nothing was written to
SYSTEM_VERSION = 0x21
DISK_NAME = "MER-DOS"
MAX_EXTENTS = 4                     # in one directory entry
MAX_RUN = 32                        # granules one extent can name
# The system files and the directory, where both disks seen have them:
# name -> (slot, attributes, update code, access code, logical track,
# granule, granules). The system is found by these places.
FIXED = {
    b"BOOT    SYS": (0x00, 0x5E, 0x7F60, 0xB21F, 0, 0, 1),
    b"DIR     SYS": (0x01, 0x5D, 0x1DA7, 0xE5F9, DIRECTORY_TRACK, 0, 2),
    b"SYS0    SYS": (0x02, 0x5F, 0x29EB, 0x0E21, 0, 1, 3),
    b"SYS1    SYS": (0x03, 0x5F, 0x29EB, 0x0E21, 16, 0, 1),
    b"SYS2    SYS": (0x04, 0x5F, 0x29EB, 0x0E21, 16, 1, 1),
    b"SYS3    SYS": (0x05, 0x5F, 0x29EB, 0x0E21, 18, 0, 1),
    b"SYS4    SYS": (0x06, 0x5F, 0x29EB, 0x0E21, 18, 1, 1),
    b"SYS5    SYS": (0x07, 0x5F, 0x29EB, 0x0E21, 19, 0, 1),
    b"SYS6    SYS": (0x20, 0x5F, 0x29EB, 0x0E21, 19, 1, 3),
}
BOOT_NAME = b"BOOT    SYS"
# Ordinary files are given entries 2..7 of a directory sector. On the
# disks seen the system files hold first and second entries and no
# ordinary file does; the program keeps to that (FORMAT.TXT section 12).
FIRST_ORDINARY = 2
ORDINARY_ENTRIES = (LAST_ENTRY_ROW - FIRST_ENTRY_ROW + 1) \
    * (SECTOR // ENTRY - FIRST_ORDINARY)
_NAME = re.compile(r"^[A-Z][A-Z0-9]{0,7}$")
_EXTENSION = re.compile(r"^([A-Z][A-Z0-9]{0,2})?$")


def name_hash(raw: bytes) -> int:
    """Hash table byte of an 11-byte name (8 + 3, space padded): each
    byte is XORed in and the result turned left by one bit; 0 becomes 1
    (0 means a free slot)."""
    value = 0
    for byte in raw[:11].ljust(11):
        value ^= byte
        value = ((value << 1) | (value >> 7)) & 0xFF
    return value or 1


def password_code(text: str) -> int:
    """16-bit code the disk keeps instead of a password (TRSDOS 2.x
    rule; on the disks seen it gives the stored codes for "PASSWORD" and
    for no password)."""
    high = low = 0xFF
    for byte in reversed(text.upper().ljust(8)[:8].encode("ascii")):
        mixed = (low ^ ((low & 7) << 5)) & 0xFF
        high, low = (mixed ^ (mixed >> 4) ^ byte) & 0xFF, \
            (((mixed << 4) & 0xFF) ^ (mixed >> 3) ^ high) & 0xFF
    return high << 8 | low


class NotMerDos(ValueError):
    """The image does not hold a directory of the known form."""


@dataclass
class Extent:
    track: int                  # logical track
    granule: int                # first granule on that track
    count: int                  # granules

    @property
    def first_row(self) -> int:
        return self.track * TRACK + self.granule * GRANULE

    @property
    def rows(self) -> range:
        return range(self.first_row, self.first_row + self.count * GRANULE)


@dataclass
class File:
    name: str                   # NAME/EXT as MER-DOS writes it
    attributes: int
    sectors: int                # sectors in the file
    last_bytes: int             # bytes used in the last sector, 0 = all
    extents: list[Extent]
    entry_row: int              # where the entry is
    entry_offset: int
    continued: bool = False     # the entry points to a continuation
    raw_name: bytes = b""       # the 11 name bytes as stored
    codes: tuple[int, int] = (NO_PASSWORD, NO_PASSWORD)  # update, access
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)      # not errors

    @property
    def system(self) -> bool:
        return bool(self.attributes & SYSTEM)

    @property
    def slot(self) -> int:
        """Number of the entry as the hash table and continuation links
        count it: entry within its sector in bits 7..5, sector in 4..0."""
        return (self.entry_offset // ENTRY) << 5 | (self.entry_row
                                                    - FIRST_ENTRY_ROW)

    @property
    def flags(self) -> str:
        """s system, i invisible, p a password is set, then the
        protection level when it is not 0."""
        level = self.attributes & LEVEL
        return ("s" if self.system else "-") \
            + ("i" if self.attributes & INVISIBLE else "-") \
            + ("p" if set(self.codes) != {NO_PASSWORD} else "-") \
            + (str(level) if level else "-")

    @property
    def size(self) -> int:
        if not self.sectors:
            return 0
        return self.sectors * SECTOR - (SECTOR - self.last_bytes
                                        if self.last_bytes else 0)

    @property
    def allocated(self) -> list[int]:
        """Rows of all granules of the file, in file order."""
        return [row for extent in self.extents for row in extent.rows]

    @property
    def rows(self) -> list[int]:
        """Rows that hold the file's data."""
        return self.allocated[:self.sectors]

    @property
    def host_name(self) -> str:
        return self.name.replace("/", ".")


def position(row: int) -> str:
    """Row number as track/sector on the disk."""
    return "%d/%d" % (row // PHYSICAL_SECTORS, row % PHYSICAL_SECTORS + 1)


class Disk:
    def __init__(self, image: bytes) -> None:
        if len(image) < (LAST_ENTRY_ROW + 1) * SECTOR:
            raise NotMerDos("image of %d bytes is too short to hold the "
                             "directory (rows %d..%d)" % (
                                 len(image), TABLE_ROW, LAST_ENTRY_ROW))
        self.image = image
        self.rows = len(image) // SECTOR
        self.tracks = self.rows // TRACK
        self.files = self._read_directory()

    def sector(self, row: int) -> bytes:
        return self.image[row * SECTOR:(row + 1) * SECTOR]

    # -- directory -----------------------------------------------------------
    def _read_directory(self) -> list[File]:
        files = []
        for row in range(FIRST_ENTRY_ROW, LAST_ENTRY_ROW + 1):
            data = self.sector(row)
            for offset in range(0, SECTOR, ENTRY):
                e = data[offset:offset + ENTRY]
                if not e[0] & IN_USE or e[0] & CONTINUATION:
                    continue
                name = e[5:16]
                if not set(name) <= PRINTABLE or name[0] == 0x20:
                    raise NotMerDos(
                        "entry in row %d at byte %d is marked in use but "
                        "its name is not text: no MER-DOS directory here"
                        % (row, offset))
                base, ext = name[:8].decode().rstrip(), name[8:].decode().rstrip()
                item = File(base + ("/" + ext if ext else ""), e[0],
                            e[20] | e[21] << 8, e[3], [], row, offset,
                            raw_name=bytes(name),
                            codes=(e[16] | e[17] << 8, e[18] | e[19] << 8))
                for i in range(22, ENTRY, 2):
                    if e[i] == 0xFF:
                        break
                    if e[i] == 0xFE:
                        item.continued = True
                        break
                    item.extents.append(Extent(e[i], e[i + 1] >> 5,
                                               (e[i + 1] & 0x1F) + 1))
                files.append(item)
        if not files:
            raise NotMerDos("no directory entry in use in rows %d..%d"
                             % (FIRST_ENTRY_ROW, LAST_ENTRY_ROW))
        return files

    def find(self, name: str) -> File:
        wanted = name.upper().replace(".", "/")
        for item in self.files:
            if item.name == wanted:
                return item
        raise KeyError(name)

    def content(self, item: File) -> bytes:
        data = b"".join(self.sector(row) for row in item.rows
                        if row < self.rows)
        return data[:item.size]

    # -- allocation ------------------------------------------------------------
    def table(self) -> set[int]:
        """Rows the allocation table marks as in use."""
        table = self.sector(TABLE_ROW)
        return {track * TRACK + granule * GRANULE + k
                for track in range(self.tracks) for granule in range(GRANULES)
                if table[track] >> granule & 1 for k in range(GRANULE)}

    def owners(self) -> dict[int, list[str]]:
        """Row -> names of the files whose granules cover it."""
        owners: dict[int, list[str]] = {}
        for item in self.files:
            for row in item.allocated:
                owners.setdefault(row, []).append(item.name)
        return owners

    def free_rows(self) -> list[int]:
        """Rows that neither a file nor the allocation table claims."""
        taken = set(self.owners()) | self.table()
        return [row for row in range(self.tracks * TRACK) if row not in taken]

    def label(self) -> tuple[str, str, str]:
        """(disk name, date, text behind the date) from the allocation
        table sector: bytes D0..D7, D8..DF and from E0. On the two
        disks: "MER-DOS", "94/03/09", "PL/CMD". In TRSDOS the text behind
        the date is the command run at start-up; that it is so here was
        not checked."""
        table = self.sector(TABLE_ROW)

        def text(raw: bytes) -> str:
            cut = raw.split(b"\r")[0]
            return "".join(chr(b) for b in cut if b in PRINTABLE).strip()
        return text(table[0xD0:0xD8]), text(table[0xD8:0xE0]), text(table[0xE0:])

    def _check_hashes(self) -> list[str]:
        return _hash_findings(self)

    # -- checking ----------------------------------------------------------------
    def check(self, bad: set[int] = frozenset()) -> list[str]:
        """Findings; empty list = nothing wrong found. Per file they are
        also left in File.problems (errors) and File.notes (remarks).
        bad: rows that could not be read from the disk."""
        findings: list[str] = []
        owners = self.owners()
        for item in self.files:
            item.problems, item.notes = [], []
            beyond = [row for row in item.allocated if row >= self.rows]
            if beyond:
                item.problems.append("%d sectors lie beyond the end of the "
                                     "image" % len(beyond))
            if item.sectors > len(item.allocated):
                item.problems.append(
                    "says %d sectors but its extents hold %d%s" % (
                        item.sectors, len(item.allocated),
                        " (continues in another entry, which is not "
                        "followed)" if item.continued else ""))
            elif item.continued:
                item.problems.append("points to a continuation entry, "
                                     "which is not followed")
            spare = (len(item.allocated) - item.sectors) // GRANULE
            if spare > 0:       # room kept by the DOS; nothing wrong with it
                item.notes.append("%d spare granule%s at its end" % (
                    spare, "" if spare == 1 else "s"))
            if not item.extents and item.sectors:
                item.problems.append("has no extent")
            inner = None if item.problems else walk(item, self.content(item))
            if inner and inner[0]:
                item.notes.append(inner[1])
            elif inner:
                item.problems.append("%s, at byte %d (sector %s)" % (
                    inner[1], inner[2], position(item.rows[inner[2] // SECTOR])))
            hit = sorted(set(item.rows) & bad)
            if hit:
                item.problems.append("unreadable sectors inside the file: "
                                     + ", ".join(position(r) for r in hit))
            findings += ["%s: %s" % (item.name, text) for text in item.problems]
        shared = {row: names for row, names in owners.items() if len(names) > 1}
        for names in sorted({tuple(v) for v in shared.values()}):
            rows = sorted(r for r, v in shared.items() if tuple(v) == names)
            findings.append("%s share %d sectors (%s..%s)" % (
                " and ".join(names), len(rows), position(rows[0]),
                position(rows[-1])))
        table = self.table()
        unmarked = sorted(set(owners) - table)
        if unmarked:
            findings.append("%d sectors belong to files but are free in the "
                            "allocation table (first: %s, file %s)" % (
                                len(unmarked), position(unmarked[0]),
                                owners[unmarked[0]][0]))
        lost = sorted(table - set(owners))
        if lost:
            findings.append("%d sectors are marked in use in the allocation "
                            "table but belong to no file (first: %s)" % (
                                len(lost), position(lost[0])))
        findings += self._check_hashes()
        outside = sorted(bad - {r for item in self.files for r in item.rows})
        if outside:
            findings.append("unreadable sectors outside every file: "
                            + ", ".join(position(r) for r in outside))
        return findings


def _hash_findings(disk: "Disk") -> list[str]:
    hashes = disk.sector(HASH_ROW)
    slots = {item.slot: item for item in disk.files}
    findings = []
    for slot, item in sorted(slots.items()):
        good = {name_hash(item.raw_name)}
        if item.raw_name == DIRECTORY_NAME:
            good.add(DIRECTORY_HASH)
        if hashes[slot] not in good:
            item.problems.append("hash table holds %02X, the name gives %02X"
                                 % (hashes[slot], name_hash(item.raw_name)))
            findings.append("%s: %s" % (item.name, item.problems[-1]))
    for sector in range(LAST_ENTRY_ROW - FIRST_ENTRY_ROW + 1):
        for entry in range(SECTOR // ENTRY):
            slot = entry << 5 | sector
            raw = disk.sector(FIRST_ENTRY_ROW + sector)[entry * ENTRY]
            if hashes[slot] and slot not in slots and not raw & IN_USE:
                findings.append("hash table holds %02X for the free entry %d "
                                "of sector %s" % (hashes[slot], entry,
                                                  position(FIRST_ENTRY_ROW
                                                           + sector)))
    return findings


def kind(data: bytes) -> str:
    """Rough kind of content, for the listing."""
    if data[:1] == b"\xff":
        return "BASIC"                      # tokenised program
    sample = data[:400]
    if sample and sum(b in PRINTABLE or b in (10, 13) for b in sample) \
            > 0.9 * len(sample):
        return "text"
    return "binary"


def walk_program(data: bytes) -> tuple[bool, str, int]:
    """Follow the load records of a program file (/CMD, /SYS) to the
    record that names the start address. Returns (sound, description,
    byte where it broke). Records: type, length, content; 01 = block to
    load (length 0..2 means 256..258; two address bytes, then the data),
    02 = start address, other types up to 1F are skipped."""
    at = blocks = 0
    while at + 2 <= len(data):
        record, length = data[at], data[at + 1]
        if record == 0x01:
            at += 2 + (length + 256 if length < 3 else length)
            blocks += 1
        elif record == 0x02:
            if at + 4 > len(data):
                break
            return True, "program of %d blocks, start address %04X" % (
                blocks, data[at + 2] | data[at + 3] << 8), at
        elif record <= 0x1F:
            at += 2 + length
        else:
            return False, "load records break after %d blocks" % blocks, at
    return False, "load records run past the end after %d blocks" % blocks, \
        min(at, max(0, len(data) - 1))


def walk_basic(data: bytes) -> tuple[bool, str, int]:
    """Follow the lines of a tokenised BASIC program (first byte FF; each
    line: address of the next line, line number, text, 00; two zero
    bytes end it). The stored addresses must grow by the length of each
    line. Returns as walk_program."""
    at, lines, before = 1, 0, None
    while at + 2 <= len(data):
        link = data[at] | data[at + 1] << 8
        if not link:
            return True, "BASIC program of %d lines" % lines, at
        end = data.find(b"\x00", at + 4)
        if end < 0:
            break
        if before is not None and link - before != end + 1 - at:
            return False, "BASIC lines break after line %d" % lines, at
        before, at, lines = link, end + 1, lines + 1
    return False, "BASIC program has no end after %d lines" % lines, \
        min(at, max(0, len(data) - 1))


def walk(item: File, data: bytes) -> tuple[bool, str, int] | None:
    """Inner structure of a file whose kind has one; None for the rest."""
    if item.raw_name in (b"BOOT    SYS", DIRECTORY_NAME) or not data:
        return None
    if item.raw_name[8:] in (b"CMD", b"SYS"):
        return walk_program(data)
    if data[:1] == b"\xff":
        return walk_basic(data)
    return None


def parse_bad(text: str) -> set[int]:
    """"1/6,7/17" (track/sector on the disk) or row numbers -> rows."""
    rows = set()
    for part in filter(None, (p.strip() for p in text.split(","))):
        if "/" in part:
            track, sector = (int(x) for x in part.split("/", 1))
            if not 1 <= sector <= PHYSICAL_SECTORS:
                raise ValueError("sector must be 1..%d: %s" % (
                    PHYSICAL_SECTORS, part))
            rows.add(track * PHYSICAL_SECTORS + sector - 1)
        else:
            rows.add(int(part))
    return rows


# -- writing -------------------------------------------------------------------
class Refused(ValueError):
    """The change cannot be made. Nothing was written."""


def raw_name(text: str) -> bytes:
    """The 11 name bytes of NAME/EXT or NAME.EXT (any case)."""
    wanted = text.upper().replace(".", "/")
    base, _, extension = wanted.partition("/")
    if not _NAME.match(base) or not _EXTENSION.match(extension):
        raise Refused(
            "%s: not a MER-DOS file name (1 to 8 letters and digits "
            "beginning with a letter, and an extension of up to 3)" % text)
    return (base.ljust(8) + extension.ljust(3)).encode("ascii")


def shown(raw: bytes) -> str:
    """Name bytes as MER-DOS writes the name."""
    base, extension = raw[:8].decode().rstrip(), raw[8:].decode().rstrip()
    return base + ("/" + extension if extension else "")


def _entry_place(slot: int) -> int:
    """Byte of the image where the entry of *slot* begins."""
    return (FIRST_ENTRY_ROW + (slot & 0x1F)) * SECTOR + (slot >> 5) * ENTRY


def _pieces(granules: list, need: int) -> list:
    """Extents for *need* granules out of the free granules *granules*
    (numbers track * 2 + granule, ascending): the smallest stretch that
    holds them all, else the largest stretches until they are enough."""
    runs: list = []
    for g in granules:
        if runs and runs[-1][0] + runs[-1][1] == g:
            runs[-1][1] += 1
        else:
            runs.append([g, 1])
    whole = sorted((r for r in runs if r[1] >= need), key=lambda r: (r[1], r[0]))
    if whole:
        chosen = [[whole[0][0], need]]
    else:
        chosen, left = [], need
        for first, count in sorted(runs, key=lambda r: (-r[1], r[0])):
            if left <= 0:
                break
            chosen.append([first, min(count, left)])
            left -= count
        chosen.sort()
    extents = []
    for first, count in chosen:
        while count > 0:
            part = min(count, MAX_RUN)
            extents.append(Extent(first // GRANULES, first % GRANULES, part))
            first, count = first + part, count - part
    return extents


class Editor:
    """An image being changed in memory. The methods refuse what they
    cannot do properly and then leave the image as it was."""

    def __init__(self, image: bytes) -> None:
        self.data = bytearray(image)

    def disk(self) -> Disk:
        return Disk(bytes(self.data))

    # -- space ------------------------------------------------------------------
    def free_granules(self) -> list:
        """Granules free in the allocation table, not locked out, inside
        the image, and named by no file."""
        disk = self.disk()
        table = disk.sector(TABLE_ROW)
        owned = {row // GRANULE for row in disk.owners()}
        tracks = min(disk.tracks, 0x60)
        return [track * GRANULES + granule
                for track in range(tracks) for granule in range(GRANULES)
                if not table[track] >> granule & 1
                and not table[0x60 + track] >> granule & 1
                and track * GRANULES + granule not in owned]

    def _mark(self, extents: list, used: bool) -> None:
        for extent in extents:
            for row in extent.rows[::GRANULE]:
                at = TABLE_ROW * SECTOR + row // TRACK
                bit = 1 << (row % TRACK // GRANULE)
                self.data[at] = self.data[at] | bit if used \
                    else self.data[at] & ~bit & 0xFF

    def _free_slot(self) -> int:
        for sector in range(LAST_ENTRY_ROW - FIRST_ENTRY_ROW + 1):
            for entry in range(FIRST_ORDINARY, SECTOR // ENTRY):
                slot = entry << 5 | sector
                if not self.data[_entry_place(slot)] & (IN_USE | CONTINUATION):
                    return slot
        raise Refused("the directory is full: it has %d entries for "
                      "ordinary files" % ORDINARY_ENTRIES)

    # -- files ------------------------------------------------------------------
    def put(self, raw: bytes, content: bytes) -> File:
        """Write a new file. The system files and the directory go to
        their fixed places, with their attributes; every other file gets
        attribute 10 (no protection, no password) and the first free
        entry."""
        if raw == DIRECTORY_NAME:
            raise Refused("DIR/SYS is the directory itself and cannot be "
                          "written as a file")
        sectors = (len(content) + SECTOR - 1) // SECTOR
        need = (sectors + GRANULE - 1) // GRANULE
        free = self.free_granules()
        if raw in FIXED:
            slot, attributes, update, access, track, granule, count = FIXED[raw]
            first = track * GRANULES + granule
            if need > count:
                raise Refused("%s: %d bytes do not fit its place of %d "
                              "sectors" % (shown(raw), len(content),
                                           count * GRANULE))
            if self.data[_entry_place(slot)] & IN_USE or any(
                    g not in free for g in range(first, first + count)):
                raise Refused("%s: its place on the disk is taken"
                              % shown(raw))
            extents = [Extent(track, granule, count)]
        else:
            slot, attributes = self._free_slot(), IN_USE
            update = access = NO_PASSWORD
            if need > len(free):
                raise Refused(
                    "%s does not fit: it needs %d sectors, %d are free" % (
                        shown(raw), need * GRANULE, len(free) * GRANULE))
            extents = _pieces(free, need)
            if len(extents) > MAX_EXTENTS:
                raise Refused(
                    "%s does not fit: the free space is in too many "
                    "pieces (it would take %d, an entry holds %d)" % (
                        shown(raw), len(extents), MAX_EXTENTS))
        if raw == BOOT_NAME:            # its entry says 5 whole sectors
            self._entry(slot, raw, attributes, (update, access),
                        GRANULE, 0, extents)
        else:
            self._entry(slot, raw, attributes, (update, access), sectors,
                        len(content) % SECTOR, extents)
        rows = [row for extent in extents for row in extent.rows]
        for n in range((len(content) + SECTOR - 1) // SECTOR):
            piece = content[n * SECTOR:(n + 1) * SECTOR].ljust(SECTOR, b"\0")
            self.data[rows[n] * SECTOR:(rows[n] + 1) * SECTOR] = piece
        self._mark(extents, True)
        return self.disk().find(shown(raw))

    def _entry(self, slot: int, raw: bytes, attributes: int, codes: tuple,
               sectors: int, last_bytes: int, extents: list) -> None:
        entry = bytearray([attributes, 0, 0, last_bytes, 0]) + raw
        for code in codes:
            entry += bytes([code & 0xFF, code >> 8])
        entry += bytes([sectors & 0xFF, sectors >> 8])
        for extent in extents:
            entry += bytes([extent.track, extent.granule << 5 | extent.count - 1])
        entry += b"\xff\xff"
        # behind the end mark: FF, but 00 in the entries of BOOT/SYS and
        # DIR/SYS, as the system leaves them
        entry = entry.ljust(ENTRY, b"\0" if raw in (BOOT_NAME, DIRECTORY_NAME)
                            else b"\xff")
        at = _entry_place(slot)
        self.data[at:at + ENTRY] = entry[:ENTRY]
        self.data[HASH_ROW * SECTOR + slot] = DIRECTORY_HASH \
            if raw == DIRECTORY_NAME else name_hash(raw)

    def remove(self, item: File) -> None:
        """Delete a file: its entry becomes 32 zero bytes, its hash table
        byte 00, its granules free. The sectors keep their content."""
        if item.raw_name in (BOOT_NAME, DIRECTORY_NAME):
            raise Refused("%s is part of every disk and cannot be deleted"
                          % item.name)
        if item.continued:
            raise Refused("%s continues in another entry, which this "
                          "program does not follow; not deleted" % item.name)
        others = {row // GRANULE for other in self.disk().files
                  if other.slot != item.slot for row in other.allocated}
        mine = [Extent(g // GRANULES, g % GRANULES, 1)
                for g in sorted({row // GRANULE for row in item.allocated})
                if g not in others and g // GRANULES < 0x60]
        self._mark(mine, False)
        at = _entry_place(item.slot)
        self.data[at:at + ENTRY] = bytes(ENTRY)
        self.data[HASH_ROW * SECTOR + item.slot] = 0


def blank(name: str = DISK_NAME, date: str = "", auto: str = "",
          boot: bytes = b"") -> bytearray:
    """A new disk of 40 tracks: every sector E5, an empty directory with
    BOOT/SYS and DIR/SYS. *boot*: content of BOOT/SYS (rows 0..4, the
    boot sector first); without it row 0 holds only the three bytes that
    name the directory track, and the disk cannot start a machine."""
    date = date or time.strftime("%y/%m/%d")
    if not re.match(r"^\d\d/\d\d/\d\d$", date):
        raise Refused("date must be YY/MM/DD: %s" % date)
    for label, text, room in (("disk name", name, 8),
                              ("AUTO command", auto, 31)):
        if len(text) > room or not all(ord(c) in PRINTABLE for c in text):
            raise Refused("%s must be at most %d printable characters: %s"
                          % (label, room, text))
    if boot and len(boot) > GRANULE * SECTOR:
        raise Refused("BOOT/SYS: %d bytes do not fit its place of %d sectors"
                      % (len(boot), GRANULE))
    data = bytearray([FILLER]) * (DISK_ROWS * SECTOR)
    data[TABLE_ROW * SECTOR:(LAST_ENTRY_ROW + 1) * SECTOR] = bytes(TRACK * SECTOR)
    table = bytearray(b"\xff" * SECTOR)
    table[0:DISK_TRACKS] = b"\xfc" * DISK_TRACKS            # allocation
    table[0x60:0x60 + DISK_TRACKS] = b"\xfc" * DISK_TRACKS  # lock-out
    table[0xCB:0xD0] = bytes([SYSTEM_VERSION, 0, 0,
                              STOCK_PASSWORD & 0xFF, STOCK_PASSWORD >> 8])
    table[0xD0:0xD8] = name.upper().ljust(8).encode("ascii")
    table[0xD8:0xE0] = date.encode("ascii")
    table[0xE0:0x100] = (auto.upper().encode("ascii") + b"\r").ljust(32, b"\0")
    data[TABLE_ROW * SECTOR:(TABLE_ROW + 1) * SECTOR] = table
    editor = Editor(bytes(data))
    slot, attributes, update, access, track, granule, count = FIXED[DIRECTORY_NAME]
    extent = Extent(track, granule, count)
    editor._entry(slot, DIRECTORY_NAME, attributes, (update, access),
                  count * GRANULE, 0, [extent])
    editor._mark([extent], True)
    editor.put(BOOT_NAME, boot or bytes([0x00, 0xFE, DIRECTORY_TRACK]))
    return editor.data


def _sound(before: list, image: bytes) -> None:
    """Refuse a result that does not check."""
    new = [f for f in Disk(image).check() if f not in before]
    if new:
        raise Refused("the result would not pass \"check\" (%s). This "
                      "is a fault of the program." % new[0])


def _replace(path: Path, data: bytes) -> None:
    """Put *data* in the place of the file *path* in one step."""
    partial = path.with_name(path.name + ".part")
    partial.write_bytes(data)
    os.replace(str(partial), str(path))


def _store(args, data: bytes, out) -> int:
    """Write a changed image: over the image, or to --to and nowhere
    else."""
    if args.to:
        state = _write(Path(args.to), data)
        out("changed image: %s  %s" % (args.to, state))
        return 1 if state.startswith("EXISTS") else 0
    if not os.access(args.image, os.W_OK):
        raise Refused("the image is write-protected. --to NEW writes "
                      "the changed image to a new file.")
    _replace(Path(args.image), data)
    out("image changed: %s" % args.image)
    return 0


def _ready(disk: Disk, args) -> list:
    """Findings of the image before a change; a damaged directory is
    changed only on request."""
    findings = disk.check()
    if findings and not args.force:
        raise Refused("the image has %d finding%s (see \"check\"); it is "
                      "not changed. --force changes it all the same." % (
                          len(findings), "" if len(findings) == 1 else "s"))
    return findings


# -- commands ----------------------------------------------------------------------
def cmd_info(disk: Disk, args, out) -> int:
    table, free = disk.table(), disk.free_rows()
    out("image: %d bytes = %d sectors of %d bytes (%d tracks of %d on the disk)"
        % (len(disk.image), disk.rows, SECTOR, disk.rows // PHYSICAL_SECTORS,
           PHYSICAL_SECTORS))
    name, date, after = disk.label()
    out("disk name: %s, date %s%s" % (
        name or "(none)", date or "(none)",
        ", start-up command field: " + after if after else ""))
    table_sector = disk.sector(TABLE_ROW)
    code = table_sector[0xCE] | table_sector[0xCF] << 8
    out("version byte: %02X; disk password code: %04X%s" % (
        table_sector[0xCB], code,
        ' (that of "PASSWORD")' if code == STOCK_PASSWORD else
        " (no password)" if code == NO_PASSWORD else ""))
    out("for the DOS: %d logical tracks of %d sectors, granules of %d sectors"
        % (disk.tracks, TRACK, GRANULE))
    out("directory: logical track %d = disk %s..%s" % (
        DIRECTORY_TRACK, position(TABLE_ROW), position(LAST_ENTRY_ROW)))
    system = [f for f in disk.files if f.system]
    out("files: %d (%d system, %d other), %d bytes in all" % (
        len(disk.files), len(system), len(disk.files) - len(system),
        sum(f.size for f in disk.files)))
    out("in use by the allocation table: %d sectors; free: %d sectors "
        "(%d bytes)" % (len(table), len(free), len(free) * SECTOR))
    return 0


def cmd_list(disk: Disk, args, out) -> int:
    out("%-13s %7s %4s %5s %-5s %-6s %s" % (
        "name", "bytes", "sect", "attr", "flags", "kind",
        "where (track/sector on the disk)"))
    for item in disk.files:
        where = ", ".join("%s..%s" % (position(e.rows[0]), position(e.rows[-1]))
                          for e in item.extents)
        out("%-13s %7d %4d    %02x %-5s %-6s %s" % (
            item.name, item.size, item.sectors, item.attributes, item.flags,
            "system" if item.system else kind(disk.content(item)), where))
    out("%d files, %d bytes" % (len(disk.files), sum(f.size for f in disk.files)))
    out("flags: s system, i invisible, p password set, digit = protection "
        "level")
    return 0


def cmd_check(disk: Disk, args, out) -> int:
    bad = parse_bad(args.bad or "")
    findings = disk.check(bad)
    for item in disk.files:
        pieces = len(item.extents)
        remarks = item.problems + item.notes
        out("%-13s %s, %d sector%s in %d piece%s%s" % (
            item.name, "ok" if not item.problems else "PROBLEM",
            item.sectors, "" if item.sectors == 1 else "s",
            pieces, "" if pieces == 1 else "s",
            "" if not remarks else ": " + "; ".join(remarks)))
    for text in findings:
        if ": " not in text or text.split(": ", 1)[0] not in {
                f.name for f in disk.files}:
            out("disk: " + text)
    out("%d files checked, %d finding%s" % (
        len(disk.files), len(findings), "" if len(findings) == 1 else "s"))
    return 1 if findings else 0


def _write(path: Path, data: bytes) -> str:
    """Write once; an existing file with other content is left alone."""
    if path.exists():
        return "already there" if path.read_bytes() == data else \
            "EXISTS WITH OTHER CONTENT, not written"
    partial = path.with_name(path.name + ".part")
    partial.write_bytes(data)
    os.replace(partial, path)
    return "written"


def cmd_extract(disk: Disk, args, out) -> int:
    try:
        wanted = [disk.find(name) for name in args.names] or disk.files
    except KeyError as missing:
        out("no such file on the disk: %s" % missing.args[0])
        return 2
    target = Path(args.to) if args.to else Path.cwd() / (
        Path(args.image).stem + "-files")
    target.mkdir(parents=True, exist_ok=True)
    failed = 0
    for item in wanted:
        state = _write(target / item.host_name, disk.content(item))
        failed += state.startswith("EXISTS")
        out("%-13s %7d bytes  %s" % (item.name, item.size, state))
    out("%d file%s in %s" % (len(wanted), "" if len(wanted) == 1 else "s", target))
    return 1 if failed else 0


def cmd_free(disk: Disk, args, out) -> int:
    free = disk.free_rows()
    runs: list[list[int]] = []
    for row in free:
        if runs and runs[-1][-1] == row - 1:
            runs[-1].append(row)
        else:
            runs.append([row])
    filled = [r for r in free if len(set(disk.sector(r))) > 1]
    out("%d free sectors in %d stretches; %d of them hold something other "
        "than one repeated byte" % (len(free), len(runs), len(filled)))
    for run in runs:
        out("  %s..%s  %d sectors" % (position(run[0]), position(run[-1]), len(run)))
    if args.to:
        state = _write(Path(args.to), b"".join(disk.sector(r) for r in free))
        out("content of the free sectors, in the order above: %s  %s" % (
            args.to, state))
        return 1 if state.startswith("EXISTS") else 0
    return 0


def cmd_add(disk: Disk, args, out) -> int:
    if args.name and len(args.files) != 1:
        raise Refused("--as names one file; %d were given" % len(args.files))
    before = _ready(disk, args)
    editor = Editor(disk.image)
    lines, changed = [], 0
    for text in args.files:
        path = Path(text)
        try:
            content = path.read_bytes()
        except OSError as e:
            raise Refused("cannot read %s: %s" % (text, e.strerror or e))
        raw = raw_name(args.name or path.name)
        name = shown(raw)
        try:
            old = editor.disk().find(name)
        except KeyError:
            old = None
        if old is not None and editor.disk().content(old) == content:
            lines.append("%-13s %7d bytes  already there" % (name, len(content)))
            continue
        if old is not None:
            if not args.replace:
                raise Refused("%s is on the disk with other content; "
                              "--replace puts the new file in its place"
                              % name)
            editor.remove(old)
        item = editor.put(raw, content)
        changed += 1
        lines.append("%-13s %7d bytes  %s, %d sector%s in %d piece%s" % (
            name, len(content), "replaced" if old is not None else "added",
            item.sectors, "" if item.sectors == 1 else "s",
            len(item.extents), "" if len(item.extents) == 1 else "s"))
    return _finish(args, before, editor, lines, changed, out)


def cmd_delete(disk: Disk, args, out) -> int:
    before = _ready(disk, args)
    editor = Editor(disk.image)
    lines, changed = [], 0
    for text in args.names:
        raw = raw_name(text)
        try:
            item = editor.disk().find(shown(raw))
        except KeyError:
            lines.append("%-13s not on the disk" % shown(raw))
            continue
        editor.remove(item)
        changed += 1
        lines.append("%-13s %7d bytes  deleted, %d sector%s free again" % (
            item.name, item.size, len(item.allocated),
            "" if len(item.allocated) == 1 else "s"))
    return _finish(args, before, editor, lines, changed, out)


def _finish(args, before: list, editor: Editor, lines: list, changed: int,
            out) -> int:
    """The end of a change: all of it is written, or none."""
    image = bytes(editor.data)
    if changed:
        _sound(before, image)
    for line in lines:
        out(line)
    if not changed:
        out("nothing to do; image not changed")
        return 0
    code = _store(args, image, out)
    out("%d sectors free" % len(Disk(image).free_rows()))
    return code


def cmd_create(args, out) -> int:
    source = Path(args.directory)
    if not source.is_dir():
        raise Refused("%s is not a directory" % args.directory)
    files, skipped = {}, []
    for path in sorted(source.iterdir()):
        if path.name.startswith("."):
            skipped.append("%s: name begins with a dot" % path.name)
        elif not path.is_file():
            skipped.append("%s: not a file" % path.name)
        else:
            raw = raw_name(path.name)
            if raw in files:
                raise Refused("%s and %s would both be %s" % (
                    files[raw].name, path.name, shown(raw)))
            files[raw] = path
    if files.pop(DIRECTORY_NAME, None) is not None:
        skipped.append("%s: the directory of the new disk is written new"
                       % shown(DIRECTORY_NAME))
    boot = files.pop(BOOT_NAME, None)
    try:
        first = boot.read_bytes() if boot else b""
    except OSError as e:
        raise Refused("cannot read %s: %s" % (e.filename, e.strerror or e))
    editor = Editor(bytes(blank(args.name, args.date or "", args.auto or "",
                                first)))
    # the system files first: their places are fixed
    try:
        content = {raw: path.read_bytes() for raw, path in files.items()}
    except OSError as e:
        raise Refused("cannot read %s: %s" % (e.filename, e.strerror or e))
    for raw in sorted(raw for raw in content if raw in FIXED):
        editor.put(raw, content[raw])
    others = sorted(raw for raw in content if raw not in FIXED)
    if len(others) > ORDINARY_ENTRIES:
        raise Refused("the files do not fit: there are %d, and the "
                      "directory has %d entries for ordinary files" % (
                          len(others), ORDINARY_ENTRIES))
    need = sum((len(content[raw]) + SECTOR * GRANULE - 1)
               // (SECTOR * GRANULE) for raw in others)
    room = len(editor.free_granules())
    if need > room:
        raise Refused("the files do not fit: they need %d sectors, the "
                      "disk has %d free for them" % (need * GRANULE,
                                                     room * GRANULE))
    for raw in others:
        editor.put(raw, content[raw])
    image = bytes(editor.data)
    _sound([], image)
    for text in skipped:
        out("left out: " + text)
    disk = Disk(image)
    system = [f for f in disk.files if f.system]
    out("%d files (%d system, %d other), %d sectors free" % (
        len(disk.files), len(system), len(disk.files) - len(system),
        len(disk.free_rows())))
    if boot is None:
        out("no BOOT/SYS among the files: a disk for files only, it "
            "cannot start the machine")
    elif len(system) < len(FIXED):
        out("not all system files are among them: the disk will not "
            "start the machine")
    state = _write(Path(args.image), image)
    out("new image: %s  %s" % (args.image, state))
    return 1 if state.startswith("EXISTS") else 0


COMMANDS = {"info": cmd_info, "list": cmd_list, "check": cmd_check,
            "extract": cmd_extract, "free": cmd_free, "add": cmd_add,
            "delete": cmd_delete}


def main(argv: list[str] | None = None, out=print) -> int:
    parser = argparse.ArgumentParser(
        prog="merdos-tools.py", description="Files of MER-DOS 2.1 "
        "(Meritum) disk images: list, check, extract, add, delete, and "
        "make a new image from a directory of files.")
    parser.add_argument("--version", action="version",
                        version="merdos-tools " + VERSION)
    sub = parser.add_subparsers(dest="command", required=True)
    for name, text in (
            ("info", "geometry, system, directory place, free space"),
            ("list", "the files: size, sectors, attributes, kind, place"),
            ("check", "consistency of directory and allocation table; with "
                      "--bad, which files hold unreadable sectors"),
            ("extract", "write files (all, or the named ones) to a directory"),
            ("free", "the sectors no file uses; --to writes their content"),
            ("add", "put files into the image"),
            ("delete", "delete files from the image"),
            ("create", "make a new image from the files of a directory")):
        p = sub.add_parser(name, help=text, description=text)
        p.add_argument("image", metavar="IMAGE")
        if name == "check":
            p.add_argument("--bad", metavar="T/S,...",
                           help="sectors that could not be read, as "
                           "track/sector on the disk (e.g. 1/6,7/17)")
        if name == "extract":
            p.add_argument("names", nargs="*", metavar="NAME",
                           help="NAME/EXT or NAME.EXT; none = all files")
            p.add_argument("--to", metavar="DIR", help="target directory "
                           "(default: <image name>-files in the working "
                           "directory)")
        if name == "free":
            p.add_argument("--to", metavar="FILE",
                           help="write the free sectors to this file")
        if name == "add":
            p.add_argument("files", nargs="+", metavar="FILE",
                           help="file to put on the disk under its own "
                           "name (NAME.EXT becomes NAME/EXT)")
            p.add_argument("--as", dest="name", metavar="NAME",
                           help="name on the disk, for a single FILE")
            p.add_argument("--replace", action="store_true",
                           help="put the file in the place of one of the "
                           "same name with other content")
        if name == "delete":
            p.add_argument("names", nargs="+", metavar="NAME",
                           help="NAME/EXT or NAME.EXT")
        if name in ("add", "delete"):
            p.add_argument("--to", metavar="NEW", help="write the changed "
                           "image to this new file and leave IMAGE as it is")
            p.add_argument("--force", action="store_true",
                           help="change an image that does not pass check")
        if name == "create":
            p.add_argument("directory", metavar="DIR",
                           help="directory with the files")
            p.add_argument("--name", default=DISK_NAME, metavar="NAME",
                           help="disk name, up to 8 characters (default: "
                           + DISK_NAME + ")")
            p.add_argument("--date", metavar="YY/MM/DD",
                           help="date of the disk (default: today)")
            p.add_argument("--auto", metavar="COMMAND",
                           help="text of the AUTO command field")
    sub.add_parser("about", help="version, maintainer, thanks",
                   description="version, maintainer, thanks")
    args = parser.parse_args(argv)
    if args.command == "about":
        out(ABOUT)
        return 0
    try:
        if args.command == "create":
            return cmd_create(args, out)
        disk = Disk(Path(args.image).read_bytes())
        return COMMANDS[args.command](disk, args, out)
    except OSError as e:
        out("cannot read %s: %s" % (args.image, e.strerror or e))
    except Refused as e:
        out("%s: %s" % (args.image, e))
        out("Nothing was written.")
    except (NotMerDos, ValueError) as e:
        out("%s: %s" % (args.image, e))
    return 2


if __name__ == "__main__":
    sys.exit(main())
