"""Build Legacy and UEFI disks from verified stable CHR downloads."""
import argparse, hashlib, io, json, os, subprocess, sys, tarfile, zipfile, zlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from build_routeros import download, version, squash_tool, verify_official
from signing import read_keys, hex_key
from chr_certificate import generate_chr
from chr_profiles import match_layout
from stable_version import fetch_metadata
from patch_chr_local_renew import patch_keyman
from check_chr_local_renew import run_checks
from chr_layout import partitions, replace_ext_file, fat16_boot
from dissect.extfs import ExtFS
from dissect.util.stream import RangeStream
from npk import NovaPackage, NpkPartID, NpkFileContainer


def verified_disk(src, ver):
    archive = src / f'chr-{ver}.img.zip'
    url = f'https://download.mikrotik.com/routeros/{ver}/{archive.name}'
    expected = fetch_metadata(url + '.sha256').decode('ascii').split()
    download(url, archive)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if expected != [digest, archive.name]:
        raise ValueError(f'Official SHA256 mismatch for {archive.name}')
    with zipfile.ZipFile(archive) as z:
        names = [n for n in z.namelist() if Path(n).name == f'chr-{ver}.img']
        if len(names) != 1:
            raise ValueError('Missing or ambiguous CHR source image')
        return z.read(names[0]), digest


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version',required=True)
    p.add_argument('--source-dir',type=Path,default=ROOT/'downloads')
    p.add_argument('--work-dir',type=Path,default=ROOT/'build/routeros')
    p.add_argument('--output-dir',type=Path,default=ROOT/'publish')
    p.add_argument('--keys',type=Path,default=ROOT/'.private/signing.env')
    a=p.parse_args();ver=version(a.version)
    work=a.work_dir.resolve()/ver;out=a.output_dir.resolve();src=a.source_dir.resolve()
    src.mkdir(parents=True,exist_ok=True)
    chrwork=work/'chr';chrwork.mkdir(exist_ok=True)
    base, archive_sha = verified_disk(src, ver)
    parts=list(partitions(base))
    if [x[0] for x in parts]!=['RouterOS Boot','RouterOS']:raise ValueError('Unexpected CHR partitions')
    _,bo,bs=parts[0];_,so,ss=parts[1]
    official=ExtFS(RangeStream(io.BytesIO(base),so,ss)).get('/var/pdb/system/image').open().read()
    pkg = NovaPackage(official[8:])
    if not verify_official(pkg):
        raise ValueError('Official CHR package signature failed')
    info = pkg[NpkPartID.NAME_INFO].data
    if info.name != 'system' or info.version != ver:
        raise ValueError('Unexpected CHR system package or version')
    oldkernel = ExtFS(RangeStream(io.BytesIO(base),bo,bs)).get('/EFI/BOOT/BOOTX64.EFI').open().read()
    kernels = [x.data for x in NpkFileContainer.unserialize_from(pkg[NpkPartID.FILE_CONTAINER].data)
               if x.name == b'boot/EFI/BOOT/BOOTX64.EFI']
    if kernels != [oldkernel]:
        raise ValueError('CHR boot kernel differs from signed package')
    # Only reuse ISO-derived files when the two verified systems are identical.
    same_system = pkg[NpkPartID.SQUASHFS].data == (work/'source.sfs').read_bytes()
    layout = match_layout(work) if same_system else None
    report = dict(version=ver, archive_sha256=archive_sha, disk_sha256=hashlib.sha256(base).hexdigest(),
                  profile=layout, system_partition_identical=True, private_key_embedded=False)
    if layout is None:
        reason = 'unknown_component' if same_system else 'different_system'
        print(f'::warning::CHR {ver} uses official licensing ({reason}). Local Renew is unavailable.')
        legacy, kernel = base, oldkernel
        report.update(mode='official', fallback_reason=reason)
    else:
        print(f'CHR {ver} matches reviewed layout {layout}')
        legacy, kernel, emulation = build_custom(a, ver, layout, work, chrwork, out, base, parts, oldkernel)
        report.update(mode='local', local_renew='loulan/loulan', level='p-unlimited', emulation=emulation)
    uefi=bytearray(legacy);uefi[bo:bo+bs]=fat16_boot(kernel,bs,bo//512)
    assert uefi[:bo]==legacy[:bo] and uefi[bo+bs:]==legacy[bo+bs:]
    records={}
    for mode,image in [('legacy-bios',legacy),('uefi',uefi)]:
        path=out/f'chr-{ver}-{mode}.img'
        if path.exists():raise ValueError('CHR output already exists')
        path.write_bytes(image);assert path.read_bytes()==image
        records[mode]={'sha256':hashlib.sha256(image).hexdigest(),'boot_filesystem':'FAT16' if mode=='uefi' else 'ext2','runtime_verified':False}
    report['variants'] = records
    (out/'chr-build.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(f"CHR {ver} Legacy/UEFI disks verified ({report['mode']})")


def build_custom(a, ver, layout, work, chrwork, out, base, parts, oldkernel):
    _,bo,bs=parts[0];_,so,ss=parts[1]
    values=read_keys(a.keys) if a.keys.exists() else os.environ
    keys={n:hex_key(values[n]) for n in ('CUSTOM_LICENSE_PRIVATE_KEY','CUSTOM_LICENSE_PUBLIC_KEY','CUSTOM_NPK_SIGN_PRIVATE_KEY','CUSTOM_NPK_SIGN_PUBLIC_KEY')}
    cert=generate_chr('AAAAAAAAAAA',keys['CUSTOM_LICENSE_PRIVATE_KEY'],0xffffffff,3)
    with tarfile.open(work/'readback.tar') as source:
        keyman=source.extractfile('./nova/bin/keyman').read()
    patched,_=patch_keyman(keyman,cert,keys['CUSTOM_LICENSE_PUBLIC_KEY'],layout)
    for name in ('CUSTOM_LICENSE_PRIVATE_KEY','CUSTOM_NPK_SIGN_PRIVATE_KEY'):
        if keys[name] in patched or keys[name].hex().encode() in patched:raise ValueError('Unexpected private key in firmware')
    emulation=run_checks(patched,base,ver,layout)
    with tarfile.open(work/'readback.tar') as source,tarfile.open(chrwork/'system.tar','w') as target:
        for member in source:
            if not member.isfile():target.addfile(member);continue
            blob=source.extractfile(member).read()
            if member.name=='./nova/bin/keyman':blob=patched
            member.size=len(blob);target.addfile(member,io.BytesIO(blob))
    with (chrwork/'system.tar').open('rb') as inp:
        subprocess.run([squash_tool('tar2sqfs'),'-c','xz','-b','262144','-e','-s','-q','-f',str(chrwork/'system.sfs')],stdin=inp,check=True)
    with (chrwork/'readback.tar').open('wb') as handle:
        subprocess.run([squash_tool('sqfs2tar'),'--root-becomes','.','--no-skip',str(chrwork/'system.sfs')],stdout=handle,check=True)
    with tarfile.open(chrwork/'system.tar') as before,tarfile.open(chrwork/'readback.tar') as after:
        aa={m.name:m for m in before};bb={m.name:m for m in after}
        assert aa.keys()==bb.keys()
        for name,m in aa.items():
            for field in ('mode','uid','gid','mtime','type','linkname','devmajor','devminor'):assert getattr(m,field)==getattr(bb[name],field)
            if m.isfile():assert before.extractfile(name).read()==after.extractfile(name).read()
    pkg=NovaPackage.load(out/f'routeros-{ver}.npk')
    pkg[NpkPartID.SQUASHFS].data=(chrwork/'system.sfs').read_bytes()
    pkg.sign(keys['CUSTOM_LICENSE_PRIVATE_KEY'],keys['CUSTOM_NPK_SIGN_PRIVATE_KEY'],signature_only=True)
    pkg.save(chrwork/'system.npk');blob=(chrwork/'system.npk').read_bytes()
    assert NovaPackage(blob[8:]).verify(keys['CUSTOM_LICENSE_PUBLIC_KEY'],keys['CUSTOM_NPK_SIGN_PUBLIC_KEY'])
    kernel=next(x.data for x in NpkFileContainer.unserialize_from(pkg[NpkPartID.FILE_CONTAINER].data) if x.name==b'boot/EFI/BOOT/BOOTX64.EFI')
    assert zlib.crc32(kernel)==0xffffffff
    assert len(oldkernel)==len(kernel)
    legacy=bytearray(base)
    allowed=replace_ext_file(legacy,so,ss,'/var/pdb/system/image',blob)
    allowed+=replace_ext_file(legacy,bo,bs,'/EFI/BOOT/BOOTX64.EFI',kernel)
    restored=bytearray(legacy)
    for pos,n in allowed:restored[pos:pos+n]=base[pos:pos+n]
    assert restored==base
    return legacy, kernel, emulation

if __name__=='__main__':main()
