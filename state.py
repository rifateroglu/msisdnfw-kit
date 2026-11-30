#!/usr/bin/env python3
"""Capture and atomically restore only the installer's explicitly listed files."""
from pathlib import Path
import json
import os
import shutil
import sys
import tempfile


def capture(folder, paths):
    folder.mkdir(parents=True, exist_ok=False)
    entries = []
    for index, value in enumerate(paths):
        path = Path(value)
        if not path.is_absolute():
            raise ValueError('Mutlak yol gerekli')
        entry = {'path': str(path), 'key': str(index)}
        if path.is_symlink():
            entry.update(kind='symlink', target=os.readlink(path))
        elif path.is_file():
            entry.update(kind='file')
            shutil.copy2(path, folder / str(index))
        elif path.exists():
            raise ValueError('Normal dosya veya symlink bekleniyordu: ' + str(path))
        else:
            entry.update(kind='absent')
        entries.append(entry)
    (folder / 'manifest.json').write_text(json.dumps(entries, indent=2))


def restore(folder):
    entries = json.loads((folder / 'manifest.json').read_text())
    for entry in entries:
        path = Path(entry['path'])
        if not path.is_absolute() or '..' in path.parts:
            raise ValueError('Gecersiz hedef')
        if entry['kind'] == 'absent':
            path.unlink(missing_ok=True)
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix='.msisdn-restore-', dir=path.parent)
        os.close(fd)
        temp = Path(name)
        try:
            if entry['kind'] == 'symlink':
                temp.unlink()
                temp.symlink_to(entry['target'])
            elif entry['kind'] == 'file':
                shutil.copy2(folder / entry['key'], temp)
            else:
                raise ValueError('Gecersiz kayit tipi')
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


if __name__ == '__main__':
    if len(sys.argv) < 3:
        raise SystemExit('Kullanim: state.py capture|restore DIZIN [YOLLAR...]')
    if sys.argv[1] == 'capture':
        capture(Path(sys.argv[2]), sys.argv[3:])
    elif sys.argv[1] == 'restore':
        restore(Path(sys.argv[2]))
    else:
        raise SystemExit('Gecersiz islem')
