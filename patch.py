"""Вибірковий патчер ресурсів Elden Ring (на основі ідеї UXM Selective Unpack).

Гра бере ресурси з архівів через шляхи на кшталт data0:/menu, data2:/map.
Для кожного вибраного ресурсу скрипт:
  1. розпаковує його файли з архівів Data0-3 і DLC у папку гри;
  2. міняє в eldenring.exe "dataN:/<ресурс>" на ".//////<ресурс>" тієї ж довжини,
     щоб гра читала цей ресурс із папки, а решту, як і раніше, з архівів.

Запуск без параметрів відкриває меню. Команди:
  python patch.py list                  список ресурсів і їхній стан
  python patch.py apply menu parts      розпакувати + пропатчити вибрані
  python patch.py unpack menu           тільки розпакувати
  python patch.py patch menu            тільки пропатчити exe
  python patch.py unpatch menu          повернути ресурс в exe до архіву
Параметри: --game <папка з eldenring.exe>, --overwrite, --force, --backup
Потрібно: Python 3.8+ і pycryptodome (python -m pip install pycryptodome).
"""
import argparse
import os
import re
import shutil
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_GAME = os.path.join(os.path.dirname(HERE), "Game")
ARCHIVES = ["Data0", "Data1", "Data2", "Data3", "DLC"]
# Яким dataN: мапиться корінь у виконуваному файлі (для повернення патчу)
DRIVE = {"asset": "data1", "map": "data2", "chr": "data3"}
PATCH_PREFIX = ".//////"  # така ж довжина, як у "data0:/"

ALIAS_RE = re.compile(rb"((?:d\0a\0t\0a\0[0-3]\0:\0/\0)|(?:\.\0/\0/\0/\0/\0/\0/\0))((?:[a-z_]\0)+)((?:/\0(?:[a-z_]\0)+)*)\0\0")


# ---------- exe ----------

def exe_path(game):
    return os.path.join(game, "eldenring.exe")


def exe_aliases(data):
    """{корінь: [(зсув, повний_рядок_utf16, патчений?)]}"""
    out = {}
    for m in ALIAS_RE.finditer(data):
        if m.start() % 2:
            continue
        root = m.group(2).decode("utf-16le")
        patched = m.group(1).startswith(b".")
        out.setdefault(root, []).append((m.start(), m.group(0)[:-2], patched))
    return out


def exe_state(entries):
    p = {e[2] for e in entries}
    return "так" if p == {True} else "ні" if p == {False} else "частково"


def write_exe(game, data, backup):
    p = exe_path(game)
    if backup and not os.path.exists(p + ".bak"):
        shutil.copy2(p, p + ".bak")
        print(f"  резервна копія: {p}.bak")
    with open(p, "wb") as f:
        f.write(data)


def set_patched(data, root, entries, patched):
    drive = DRIVE.get(root, "data0") + ":/"
    n = 0
    for off, s, is_p in entries:
        if is_p == patched:
            continue
        rest = s[14:]  # після 7-символьного префікса
        new = (PATCH_PREFIX if patched else drive).encode("utf-16le") + rest
        assert len(new) == len(s)
        data[off:off + len(s)] = new
        n += 1
    return n


# ---------- архіви ----------

def path_hash(p):
    h = 0
    for c in p.lower():
        h = (h * 0x85 + ord(c)) & 0xFFFFFFFFFFFFFFFF
    return h


def load_keys():
    text = open(os.path.join(HERE, "keys.txt"), encoding="utf-8").read()
    return dict(re.findall(r"\[([\w/]+)\]\s*(-----BEGIN RSA PUBLIC KEY-----.*?-----END RSA PUBLIC KEY-----)", text, re.S))


def load_dictionary():
    """{корінь: {хеш: шлях}}"""
    roots = {}
    for line in open(os.path.join(HERE, "EldenRingDictionary.txt"), encoding="utf-8", errors="replace"):
        p = line.strip()
        if not p.startswith("/") or p.count("/") < 2:
            continue
        root = p.split("/")[1].lower()
        roots.setdefault(root, {})[path_hash(p)] = p
    return roots


_bhd_cache = {}


def read_bhd(game, arc):
    if arc in _bhd_cache:
        return _bhd_cache[arc]
    path = os.path.join(game, arc + ".bhd")
    if not os.path.exists(path):
        _bhd_cache[arc] = None
        return None
    raw = open(path, "rb").read()
    if raw[:4] != b"BHD5":
        from Crypto.PublicKey import RSA

        key = RSA.import_key(load_keys()[arc])
        n = key.size_in_bytes()
        raw = b"".join(pow(int.from_bytes(raw[i:i + n], "big"), key.e, key.n).to_bytes(n, "big")[1:]
                       for i in range(0, len(raw), n))
        if raw[:4] != b"BHD5":
            sys.exit(f"Не вдалося розшифрувати {path}: ключ не підходить (інша версія гри?)")
    entries = {}
    bucket_count, bucket_off = struct.unpack_from("<ii", raw, 16)
    for b in range(bucket_count):
        count, off = struct.unpack_from("<ii", raw, bucket_off + 8 * b)
        for j in range(count):
            fh, padded, unpadded, data_off, _sha, aes_off = struct.unpack_from("<Qiiqqq", raw, off + 40 * j)
            entries[fh] = (padded, unpadded, data_off, aes_off)
    _bhd_cache[arc] = (raw, entries)
    return _bhd_cache[arc]


def files_for(game, root, dictionary):
    """[(архів, шлях, запис)] для всіх файлів кореня, що є в архівах"""
    want = dictionary.get(root, {})
    res = []
    for arc in ARCHIVES:
        b = read_bhd(game, arc)
        if not b:
            continue
        for fh, path in want.items():
            if fh in b[1]:
                res.append((arc, path, b[1][fh]))
    return res


def unpack(game, root, dictionary, overwrite):
    from Crypto.Cipher import AES

    files = files_for(game, root, dictionary)
    if not files:
        print(f"  {root}: у словнику немає файлів цього ресурсу, нема що розпаковувати")
        return False
    done = skipped = 0
    handles = {}
    try:
        for arc, path, (padded, unpadded, data_off, aes_off) in files:
            dst = os.path.join(game, *path.strip("/").split("/"))
            if os.path.exists(dst) and not overwrite:
                skipped += 1
                continue
            raw = read_bhd(game, arc)[0]
            f = handles.get(arc) or handles.setdefault(arc, open(os.path.join(game, arc + ".bdt"), "rb"))
            f.seek(data_off)
            data = bytearray(f.read(padded))
            if aes_off:
                cipher = AES.new(raw[aes_off:aes_off + 16], AES.MODE_ECB)
                (ranges,) = struct.unpack_from("<i", raw, aes_off + 16)
                for r in range(ranges):
                    s, e = struct.unpack_from("<qq", raw, aes_off + 20 + 16 * r)
                    if s != -1 and e != -1 and s != e:
                        data[s:e] = cipher.decrypt(bytes(data[s:e]))
            if unpadded:
                data = data[:unpadded]
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, "wb") as out:
                out.write(data)
            done += 1
    finally:
        for f in handles.values():
            f.close()
    print(f"  {root}: розпаковано {done}, пропущено вже наявних {skipped}")
    return True


def loose_count(game, files):
    return sum(os.path.exists(os.path.join(game, *p.strip("/").split("/"))) for _, p, _ in files)


def human(n):
    for u in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024:
            return f"{n:.0f} {u}"
        n /= 1024
    return f"{n:.1f} ТБ"


# ---------- команди ----------

def table(game, aliases, dictionary):
    rows = []
    for root in sorted(aliases):
        files = files_for(game, root, dictionary)
        size = sum(e[1] or e[0] for _, _, e in files)
        rows.append((root, files, size))
    print(f"{'#':>3}  {'ресурс':<20}{'файлів':>8}{'розмір':>11}{'в папці':>10}  exe пропатчено")
    for i, (root, files, size) in enumerate(rows, 1):
        print(f"{i:>3}  {root:<20}{len(files):>8}{human(size):>11}{loose_count(game, files):>10}  {exe_state(aliases[root])}")
    return rows


def run(game, roots, action, args, dictionary):
    data = bytearray(open(exe_path(game), "rb").read())
    aliases = exe_aliases(data)
    bad = [r for r in roots if r not in aliases]
    if bad:
        sys.exit(f"Невідомі ресурси: {', '.join(bad)}. Список: python patch.py list")
    changed = 0
    for root in roots:
        print(f"[{root}]")
        if action in ("apply", "unpack"):
            unpack(game, root, dictionary, args.overwrite)
        if action in ("apply", "patch"):
            files = files_for(game, root, dictionary)
            have = loose_count(game, files)
            if not files and not args.force:
                print("  НЕ патчу: у словнику немає файлів цього ресурсу (або --force).")
                continue
            if have < len(files) and not args.force:
                print(f"  НЕ патчу: у папці {have} з {len(files)} файлів, гра не знайде решту."
                      f" Спершу розпакуй (або --force).")
                continue
            n = set_patched(data, root, aliases[root], True)
            print(f"  exe: змінено рядків {n}")
            changed += n
        if action == "unpatch":
            n = set_patched(data, root, aliases[root], False)
            print(f"  exe: повернуто рядків {n} (розпаковані файли лишились, їх можна видалити)")
            changed += n
    if changed:
        write_exe(game, data, args.backup)


def menu(game, args, dictionary):
    aliases = exe_aliases(open(exe_path(game), "rb").read())
    print("Зчитую архіви...\n")
    rows = table(game, aliases, dictionary)
    sel = input("\nНомери або назви ресурсів через пробіл (Enter = вихід): ").split()
    if not sel:
        return
    roots = []
    for s in sel:
        if s.isdigit() and 1 <= int(s) <= len(rows):
            roots.append(rows[int(s) - 1][0])
        else:
            roots.append(s.lower())
    print("\n1 - розпакувати і пропатчити\n2 - тільки розпакувати\n3 - тільки пропатчити exe\n4 - повернути в exe архів")
    action = {"1": "apply", "2": "unpack", "3": "patch", "4": "unpatch"}.get(input("Дія: ").strip())
    if action:
        run(game, roots, action, args, dictionary)


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="Вибірковий патчер ресурсів Elden Ring")
    ap.add_argument("command", nargs="?", choices=["list", "apply", "unpack", "patch", "unpatch"])
    ap.add_argument("resources", nargs="*", help="назви ресурсів зі списку (msg, font, menu, parts...)")
    ap.add_argument("--game", default=DEFAULT_GAME, help="папка з eldenring.exe")
    ap.add_argument("--overwrite", action="store_true", help="перезаписувати вже розпаковані файли")
    ap.add_argument("--force", action="store_true", help="патчити exe, навіть якщо розпаковано не все")
    ap.add_argument("--backup", action="store_true", help="зберегти eldenring.exe.bak перед першою зміною")
    args = ap.parse_args()
    if not os.path.exists(exe_path(args.game)):
        sys.exit(f"Не знайдено eldenring.exe у {args.game}")
    try:
        import Crypto  # noqa: F401
    except ImportError:
        sys.exit("Потрібен pycryptodome:  python -m pip install pycryptodome")
    dictionary = load_dictionary()
    if args.command is None:
        return menu(args.game, args, dictionary)
    if args.command == "list":
        return table(args.game, exe_aliases(open(exe_path(args.game), "rb").read()), dictionary)
    if not args.resources:
        sys.exit("Вкажи ресурси, наприклад: python patch.py apply menu")
    run(args.game, [r.lower() for r in args.resources], args.command, args, dictionary)
    print("Готово.")


if __name__ == "__main__":
    main()
