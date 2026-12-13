"""Prepare verified virtual disks and a concise download table for GitHub Releases."""
import argparse,hashlib,json,os,subprocess,zipfile
from pathlib import Path
from datetime import datetime,timezone
from stable_version import resolve_version


def chr_notes(report, ver):
    if report['version'] != ver or report['mode'] not in ('local', 'official'):
        raise ValueError('Unexpected CHR build version or mode')
    if report['mode'] == 'official':
        reason = ('同版本 ISO 和 CHR 的系统文件不同。' if report.get('fallback_reason') == 'different_system'
                  else '当前组件与已验证的版本不匹配。')
        return ('**CHR 使用官方授权，不包含本地 Renew。** ' + reason +
                'Legacy 使用官方原盘，UEFI 仅转换启动分区。')
    if report['emulation']['version'] != ver or not report['emulation']['cases']['correct']['accepted']:
        raise ValueError('Missing successful CHR emulation for this version')
    return (f"CHR 本地 Renew 指令模拟通过，匹配 {report['profile']} 的组件。"
            "账号和密码均为 `loulan`，等级为 `p-unlimited`。")


def zipped(source):
    target=source.with_suffix(source.suffix+'.zip')
    with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED,compresslevel=6) as z:z.write(source,source.name)
    with zipfile.ZipFile(target) as z:
        if z.testzip() is not None:raise ValueError('ZIP integrity failure')
    source.unlink()
    return target


def main():
    p=argparse.ArgumentParser();p.add_argument('--version',required=True);p.add_argument('--output-dir',type=Path,default=Path('publish'));a=p.parse_args()
    out=a.output_dir;ver=resolve_version(a.version)
    report=json.loads((out/'chr-build.json').read_text(encoding='utf-8'))
    notes=chr_notes(report,ver)
    # Stable human-facing file names; the release tag distinguishes rebuilds.
    (out/f'mikrotik-{ver}-custom.iso').rename(out/f'mikrotik-{ver}.iso')
    zipped(out/f'install-image-{ver}-custom.img').rename(out/f'install-image-{ver}.img.zip')
    extras=sorted(p for p in out.glob('*.npk') if p.name!=f'routeros-{ver}.npk')
    with zipfile.ZipFile(out/f'all-packages-x86-{ver}.zip','w',zipfile.ZIP_DEFLATED) as z:
        for item in extras:z.write(item,item.name)
    for item in extras:item.unlink()
    formats=[('qcow2','qcow2'),('vmdk','vmdk'),('vdi','vdi'),('vhd','vpc'),('vhdx','vhdx')]
    for mode in ('uefi','legacy-bios'):
        raw=out/f'chr-{ver}-{mode}.img'
        if hashlib.sha256(raw.read_bytes()).hexdigest()!=report['variants'][mode]['sha256']:
            raise ValueError(f'CHR image changed before packaging: {mode}')
        for ext,fmt in formats:
            if (mode == 'uefi' and ext == 'vhd') or (mode == 'legacy-bios' and ext == 'vhdx'):
                continue
            target=raw.with_suffix('.'+ext)
            command=['qemu-img','convert','-f','raw','-O',fmt]
            if fmt=='vpc':command+=['-o','force_size=on']
            subprocess.run(command+[str(raw),str(target)],check=True)
            subprocess.run(['qemu-img','compare','-f','raw','-F',fmt,str(raw),str(target)],check=True)
            zipped(target)
        zipped(raw)
    tag=f'routeros-{ver}-{os.environ["GITHUB_RUN_ID"]}-{os.environ["GITHUB_RUN_ATTEMPT"]}'
    base=f'https://github.com/{os.environ["GITHUB_REPOSITORY"]}/releases/download/{tag}/'
    def link(name):
        if not (out/name).is_file():raise ValueError('Release table points to missing asset: '+name)
        return f'[{name}]({base}{name})'
    text=f'''架构：`x86 / x86_64`  ·  版本：`{ver}`  ·  频道：`stable`<br>
构建时间：{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}

### RouterOS 安装与升级

| 用途 | 下载 |
| --- | --- |
| 已安装 RouterOS：主系统包 | {link(f'routeros-{ver}.npk')} |
| 额外功能包合集 | {link(f'all-packages-x86-{ver}.zip')} |
| 从光盘安装 / 虚拟机安装 | {link(f'mikrotik-{ver}.iso')} |
| 写盘安装镜像（不是 CHR） | {link(f'install-image-{ver}.img.zip')} |

### CHR 虚拟机系统盘

{notes}

请按虚拟机启动方式选择磁盘。使用 UEFI 时请关闭 Secure Boot。

| 平台 / 格式 | UEFI | Legacy BIOS |
| --- | --- | --- |
'''
    for label,ext in [('通用 Raw 磁盘','img'),('QEMU / KVM / PVE','qcow2'),('VMware','vmdk'),('VirtualBox','vdi'),('Hyper-V 第一代','vhd'),('Hyper-V 第二代','vhdx')]:
        text+=f'| {label} | {link(f"chr-{ver}-uefi.{ext}.zip")} | {link(f"chr-{ver}-legacy-bios.{ext}.zip")} |\n' if ext not in ('vhd','vhdx') else (f'| {label} | — | {link(f"chr-{ver}-legacy-bios.{ext}.zip")} |\n' if ext=='vhd' else f'| {label} | {link(f"chr-{ver}-uefi.{ext}.zip")} | — |\n')
    text+='''
<details>
<summary>校验与构建说明</summary>

固件签名、官方 CHR 压缩包 SHA256、镜像读回及虚拟磁盘格式转换校验通过。新构建尚未做整机启动测试。
Windows 激活工具仅保留在本地，不随仓库或 Release 发布。

'''
    # Remove stale pre-packaging hashes before producing the final manifest.
    sums=out/'SHA256SUMS';sums.unlink(missing_ok=True)
    sums.write_text(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n' for p in sorted(out.iterdir()) if p.is_file()),encoding='ascii')
    text+=f'{link("SHA256SUMS")} · {link("build.json")} · {link("chr-build.json")}\n\n</details>\n'
    (out/'RELEASE.md').write_text(text,encoding='utf-8')

if __name__=='__main__':main()
