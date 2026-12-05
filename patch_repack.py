import re, sys, pathlib
p = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "repack_apk.py")
s = p.read_text()
if "ALIAS_LIB_PATCH" in s:
    print("already patched"); sys.exit(0)
s, n1 = re.subn(r'name\.endswith\("/lib(?:tile|ksud)\.so"\)',
                'name.endswith(("/libtile.so", "/libksud.so"))', s)
m = re.search(r'^([ \t]*)lib_path = f"lib/\{arch\}/(lib(?:tile|ksud)\.so)"\n', s, re.M)
if not m:
    print("X lib_path line not found"); sys.exit(1)
ind = m.group(1)
am = re.compile(r'^[ \t]*zout\.writestr\(entry, ksud_bytes\)\n', re.M).search(s, m.end())
if not am:
    print("X writestr line not found"); sys.exit(1)
ins = (f'{ind}# ALIAS_LIB_PATCH: app libtile.so / GhostLock libksud.so\n'
       f'{ind}for _alias in ("libtile.so", "libksud.so"):\n'
       f'{ind}    if f"lib/{{arch}}/{{_alias}}" == lib_path:\n'
       f'{ind}        continue\n'
       f'{ind}    _entry = ZipInfo(filename=f"lib/{{arch}}/{{_alias}}")\n'
       f'{ind}    _entry.compress_type = ZIP_DEFLATED\n'
       f'{ind}    zout.writestr(_entry, ksud_bytes)\n')
s = s[:am.end()] + ins + s[am.end():]
s, n3 = re.subn(r'missing = \[arch for arch in arch_filters if f"lib/\{arch\}/lib(?:tile|ksud)\.so" not in names\]',
 'missing = [arch for arch in arch_filters if any(f"lib/{arch}/{n}" not in names for n in ("libtile.so", "libksud.so"))]', s)
p.write_text(s)
print(f"patched: drop {n1}, assert {n3}")
