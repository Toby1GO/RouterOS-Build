"""Reviewed CHR layouts, identified by the exact original component bytes."""
import hashlib
import tarfile


PROFILES = {
    '7.25.1': {
        'keyman_sha256': '6d81e5da8f13f48c5c87c57140ed9dc30ebba33ca35e000189be89198f4c86af',
        'status_offset': 0x654,
        'error_offset': 0x658,
    },
    '7.25.2': {
        'keyman_sha256': 'b96291ca4290d6f67fc10fab2d7adb8777a0d1e8e7d8450fef427fdcd01fc1cf',
        'status_offset': 0x674,
        'error_offset': 0x678,
    },
}


def match_layout(work):
    # The labels identify the first reviewed release, not the target version.
    with tarfile.open(work / 'source.tar') as source:
        digest = hashlib.sha256(source.extractfile('./nova/bin/keyman').read()).hexdigest()
    return next((name for name, profile in PROFILES.items()
                 if profile['keyman_sha256'] == digest), None)


def profile_for(version):
    if version not in PROFILES:
        raise ValueError(f'CHR local Renew has no validated profile for {version}; '
                         f'supported versions: {", ".join(PROFILES)}')
    return PROFILES[version]


def plt_imports(elf):
    symbols = elf.get_section_by_name('.dynsym')
    base = elf.get_section_by_name('.plt').header.sh_addr
    return {symbols.get_symbol(r.entry.r_info_sym).name: base + 16 * (i + 1)
            for i, r in enumerate(elf.get_section_by_name('.rel.plt').iter_relocations())}
