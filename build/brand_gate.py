#!/usr/bin/env python3
"""
CyberOps365 brand gate — GATE AT THE ACTION (T-104277, architect #448079 + ServerTech #448069).
Refuses (exit non-zero, caller does nothing) unless the agent is CyberOps365-branded.

Brand convention (verified: rmmagent cyberops365-brand overlay + ServerTech #448069):
  CompanyName     must contain "Re-Mark Technologies Group"   (legal entity / Authenticode publisher)
  ProductName     must contain "CyberOps365"                  (product brand)
  FileDescription must contain "CyberOps365"
  Embedded icon   must match the approved CyberOps365 .ico     (--expect-icon-sha; Frank's PRIMARY criterion)

Used by:
  - sign gate (pre-sign, VM122)   : brand_gate.py <exe> --manifest build/manifest.sha256 [--expect-icon-sha X]
  - placement gate (/dl, signed)  : brand_gate.py <exe> --require-signed [--expect-icon-sha X]
"""
import sys, argparse, subprocess, hashlib
import pefile

COMPANY = "Re-Mark Technologies Group"
BRAND = "CyberOps365"
SIGNER = "Re-Mark Technologies Group"
# The approved CO365 mark Frank locked 2026-09-11 (neon cyberops365-agent.ico sha256 477b8a11...),
# as embedded in the gated branded build. Icon check is MANDATORY (Frank's PRIMARY criterion; arch2d2 Finding 1).
APPROVED_ICON_SHA = "d582642a8d5bafa2757b3df1feb1af3ddc4f80f359a1aa7c12964f61e7b86aa0"


def versioninfo(path):
    pe = pefile.PE(path, fast_load=False)
    got = {}
    for fi in getattr(pe, "FileInfo", []):
        for e in fi:
            if hasattr(e, "StringTable"):
                for st in e.StringTable:
                    for k, v in st.entries.items():
                        got[k.decode(errors="replace")] = v.decode(errors="replace").strip()
    return got


def embedded_icon_sha(path):
    """sha256 over the exe's embedded RT_ICON image bytes (stable icon fingerprint)."""
    pe = pefile.PE(path, fast_load=False)
    pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
    blobs = []
    RT_ICON = 3
    for entry in getattr(pe, "DIRECTORY_ENTRY_RESOURCE", pefile.Structure).entries:
        if getattr(entry, "id", None) == RT_ICON:
            for e2 in entry.directory.entries:
                for e3 in e2.directory.entries:
                    d = e3.data.struct
                    blobs.append(pe.get_data(d.OffsetToData, d.Size))
    if not blobs:
        return None
    h = hashlib.sha256()
    for b in sorted(blobs):
        h.update(b)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--require-signed", action="store_true")
    ap.add_argument("--manifest")
    ap.add_argument("--expect-icon-sha", help="required embedded-icon sha256 (the approved CyberOps365 .ico)")
    ap.add_argument("--print-icon-sha", action="store_true", help="just print the embedded icon sha and exit")
    a = ap.parse_args()

    if a.print_icon_sha:
        print(embedded_icon_sha(a.file))
        return

    fails = []
    vi = versioninfo(a.file)
    if COMPANY.lower() not in vi.get("CompanyName", "").lower():
        fails.append(f"CompanyName={vi.get('CompanyName')!r} does not contain {COMPANY!r}")
    for field in ("ProductName", "FileDescription"):
        if BRAND.lower() not in vi.get(field, "").lower():
            fails.append(f"{field}={vi.get(field)!r} does not contain {BRAND!r}")

    # icon check is MANDATORY (not optional): the exe must embed the approved CO365 mark
    expect_icon = a.expect_icon_sha or APPROVED_ICON_SHA
    got_icon = embedded_icon_sha(a.file)
    if got_icon is None:
        fails.append("no embedded icon found (icon is mandatory)")
    elif got_icon.lower() != expect_icon.lower():
        fails.append(f"embedded icon sha {got_icon} != approved {expect_icon}")

    if a.manifest:
        h = hashlib.sha256(open(a.file, "rb").read()).hexdigest()
        allowed = {l.split()[0].lower() for l in open(a.manifest)
                   if l.strip() and not l.startswith("#")}
        if h.lower() not in allowed:
            fails.append(f"sha256 {h} absent from manifest {a.manifest}")

    if a.require_signed:
        try:
            r = subprocess.run(["osslsigncode", "verify", a.file], capture_output=True, text=True)
            out = r.stdout + r.stderr
        except FileNotFoundError:
            out = ""
            fails.append("osslsigncode not installed — cannot verify Authenticode signer")
        if SIGNER.lower() not in out.lower():
            fails.append(f"Authenticode signer is not {SIGNER!r}")

    if fails:
        print(f"BRAND GATE: REFUSED  {a.file}")
        for f in fails:
            print(f"  FAIL: {f}")
        sys.exit(1)

    print(f"BRAND GATE: PASS  {a.file}")
    print(f"  CompanyName     = {vi.get('CompanyName')}")
    print(f"  ProductName     = {vi.get('ProductName')}")
    print(f"  FileDescription = {vi.get('FileDescription')}")
    print(f"  icon-sha        = {got_icon} (matches approved CO365 mark)")
    sys.exit(0)


if __name__ == "__main__":
    main()
