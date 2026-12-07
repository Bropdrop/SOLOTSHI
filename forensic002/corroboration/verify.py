#!/usr/bin/env python3
"""Re-check supplemental target custody without running any historical program."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
from html import unescape
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from acquire_sources import acquire
from read_rar import iter_members
from verify_targets import check_signature, historical_key

CACHE = ROOT / '.cache' / 'forensic002' / 'corroboration'
TEAM = '4D1A772151CA6FD696F4DA3987ACBC9E55266F63'


def check(value, message):
    if not value:
        raise ValueError(message)


def project_signature(src, sig, key, cache):
    # Separate temporary keyring. No global trust, config, or automatic key retrieval.
    with tempfile.TemporaryDirectory(dir=cache) as directory:
        keyring = Path(directory) / 'release-key.gpg'
        cmd = ['gpg', '--no-options', '--homedir', directory, '--batch', '--no-autostart', '--no-auto-key-retrieve']
        subprocess.run(cmd + ['--output', str(keyring), '--dearmor', str(key)], check=True,
                       capture_output=True, timeout=30)
        result = subprocess.run(cmd + ['--no-default-keyring', '--keyring', str(keyring), '--status-fd', '1',
                                       '--verify', str(sig), str(src)], check=True, capture_output=True, timeout=30)
    records = [s.split() for s in result.stdout.decode().splitlines() if s.startswith('[GNUPG:] VALIDSIG ')]
    check(len(records) == 1 and records[0][2] == TEAM, 'unexpected TrueCrypt release key')
    return {'fingerprint': records[0][2], 'signed_date': records[0][3]}


def text(path):
    return ' '.join(unescape(re.sub('<[^>]+>', ' ', path.read_text(errors='replace'))).split())


def codefiles(path):
    with zipfile.ZipFile(path) as archive:
        return {n: archive.read(n) for n in archive.namelist() if n.lower().endswith(('.c', '.h', '.cpp', '.hpp'))}


def pe_evidence(files):
    data = files['bitcoin.exe']
    check(data[:2] == b'MZ' and len(data) >= 64, 'expected Windows executable image')
    pe = struct.unpack_from('<I', data, 60)[0]
    check(data[pe:pe + 4] == b'PE\0\0', 'incorrect PE header')
    stamp = struct.unpack_from('<I', data, pe + 8)[0]
    return {'sha256': sha256(data).hexdigest(), 'size': len(data), 'coff_timestamp_offset': pe + 8,
            'timestamp_integer': stamp, 'timestamp_utc': datetime.fromtimestamp(stamp, timezone.utc).isoformat()}


def audit(paths, cache):
    key = historical_key(paths['e4m-key-page'].read_bytes())
    check(paths['e4m202'].read_bytes() == paths['e4m202-original'].read_bytes(),
          'E4M archive and original-site capture differ')
    times = {i: check_signature(key, paths[i + '-sig'].read_bytes(), paths[i].read_bytes())
             for i in ('e4m202', 'e4m202a')}
    with zipfile.ZipFile(paths['e4m202a']) as ar:
        patch_files = {f.filename: sha256(ar.read(f)).hexdigest() for f in ar.infolist() if not f.is_dir()}
    tc = project_signature(paths['tc100'], paths['tc100-sig'], paths['tc-team-key'], cache)
    early = codefiles(paths['e4m202'])
    later = codefiles(paths['tc100'])
    digest_paths = {}
    for name, data in early.items():
        digest_paths.setdefault(sha256(data).hexdigest(), []).append(name)
    copies = {n: digest_paths[d] for n, b in later.items() if (d := sha256(b).hexdigest()) in digest_paths}
    with zipfile.ZipFile(paths['drive40']) as archive:
        contents = {m.filename: {'size': m.file_size, 'sha256': sha256(archive.read(m)).hexdigest()}
                    for m in archive.infolist() if not m.is_dir()}
    for i in ['drive-2001', 'drive-2003']:
        s = text(paths[i])
        check(all(name in s for name in ['Paul Le Roux', 'Shaun Hollingworth', 'Wilfried Hafner']), 'creator notice changed')
    check('TEST HOMEPAGE' in text(paths['drive-source-offer']) and
          'private area username and password' in text(paths['drive-download']), 'access notice changed')

    release = paths['btc010-rar'].read_bytes()
    check(all(release == paths[i].read_bytes() for i in ('ia-btc', 'zorinaq-2013')),
          'later nominal Bitcoin 0.1.0 witness differs')
    targets = {i: dict(iter_members(paths[i], all_members=True)) for i in ['btc010-rar', 'btc013']}
    parsed = {i: pe_evidence(files) for i, files in targets.items()}
    emitted = 'Thu Jan 8 14:27:40 EST 2009'
    check(emitted in text(paths['btc-release-email']), 'historical mailing-list date changed')
    release_time = datetime.fromisoformat('2009-01-08T19:27:40+00:00')
    delta = datetime.fromisoformat(parsed['btc010-rar']['timestamp_utc']) - release_time
    mail = subprocess.check_output(['pdftotext', '-layout', '-f', '3', '-l', '4',
                                    str(paths['finney-correspondence']), '-'], timeout=30).decode()
    m = re.search(r'bitcoin-0\.1\.1\.rar \(filesize ([0-9,]+)\)', mail)
    check(m is not None, 'attachment size statement missing')
    return {'signed_e4m_utc': times, 'signed_patch_members': patch_files, 'tc_signature': tc,
            'e4m202_c_family_files': len(early), 'tc100_c_family_files': len(later),
            'byte_identical_tc_to_e4m202': copies, 'drive40_zip_members': contents,
            'le_roux_2003_2009_verified_new_individual_source_files': 0, 'training_admissions': [],
            'nominal_010_equal_later_witnesses': ['zorinaq-2013', 'ia-btc'],
            'pe': parsed, 'coff_seconds_after_announcement': int(delta.total_seconds()),
            'reported_011_rar_bytes': int(m[1].replace(',', '')), 'nominal_010_rar_bytes': len(release)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--offline', action='store_true')
    parser.add_argument('--cache', type=Path, default=CACHE)
    args = parser.parse_args()
    records = json.loads((HERE / 'manifest.json').read_text())
    paths = {r['id']: acquire(r, args.cache, args.offline) for r in records}
    results = audit(paths, args.cache)
    print(json.dumps(results, indent=2, sort_keys=True))
    check(results == json.loads((HERE / 'results.json').read_text()), 'custody observations changed')


if __name__ == '__main__':
    main()
