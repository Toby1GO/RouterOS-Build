# RouterOS 私有构建

GitHub Actions 每天北京时间 06:23 检查官方 RouterOS 7 **stable**。如果当前版本还没有成功发布，工作流会自动构建、校验并创建 Release。已发布的版本会跳过，失败后下次检查会重试。
需要立即重建时，选择 Actions → **Build and release RouterOS** → **Run workflow**，无需填写版本。取消勾选 `release` 可只生成构建产物。打包前会再次确认 stable 版本，避免混用不同版本的文件。
完成后到 Releases，按下载表选择安装镜像或 CHR 磁盘。Windows 激活器及其编译文件仅保留本地，不再上传。

## 下载选择

| 使用方式 | 文件 |
| --- | --- |
| 安装普通 x86 RouterOS | mikrotik-版本.iso |
| 写盘安装普通 RouterOS | install-image-版本.img.zip（不是 CHR） |
| 升级已安装的自定义 RouterOS | routeros-版本.npk |
| 额外功能包 | all-packages-x86-版本.zip |
| CHR 通用磁盘 | chr-版本-uefi.img.zip / chr-版本-legacy-bios.img.zip |
| PVE / QEMU / KVM | 对应 CHR qcow2.zip |
| VMware | 对应 CHR vmdk.zip |
| VirtualBox | 对应 CHR vdi.zip |
| Hyper-V 第一代 / 第二代 | Legacy vhd.zip / UEFI vhdx.zip |

CHR 两版系统分区相同，启动分区分别为 ext2（Legacy）和 FAT16（UEFI），不是简单改名。
UEFI 需要关闭 Secure Boot。请先看 Release 的 CHR 说明或 `chr-build.json` 的 `mode` 字段。

- `local` 表示原始 keyman 文件与已验证的组件完全相同，且本地 Renew 模拟检查通过。账号和密码均为 `loulan`，等级为 `p-unlimited`。`profile` 是组件最初验证时的版本，镜像版本以 `version` 为准。
- `official` 表示组件发生变化。CHR 保留官方授权，不含本地 Renew。Legacy 使用官方原盘，UEFI 仅转换启动分区。核对新组件后可手动重建同一版本。

工作流自动获取官方 CHR 压缩包及对应的 SHA256，核对系统包签名、版本、内核和系统文件。校验失败会停止发布。
普通 x86 部分按 ELF 结构定位，仍会拒绝不兼容的内核或镜像布局。所有构建需要通过签名、文件系统、镜像读回、指令模拟和磁盘格式比较检查才发布。静态校验不能代替新构建的整机启动测试。
每次发布使用独立标签，保留旧产物。

## 构建密钥

使用仓库现有四个 Actions Secrets：`CUSTOM_LICENSE_PRIVATE_KEY`、`CUSTOM_LICENSE_PUBLIC_KEY`、`CUSTOM_NPK_SIGN_PRIVATE_KEY`、`CUSTOM_NPK_SIGN_PUBLIC_KEY`。
本地 `.private/` 始终忽略。固件内只有公钥和已签好的 CHR 证书，不内置签名私钥。
保留现有密钥，不要随意旋转，以免与已安装镜像不匹配。

## 本地构建

Ubuntu 24.04、Python 3.12：

```bash
sudo apt-get install squashfs-tools-ng qemu-utils
python -m pip install -r requirements.txt
version=$(python scripts/stable_version.py)
python scripts/build_routeros.py --version "$version"
python tests/check_chr_profile.py "$version"
python scripts/build_chr.py --version "$version"
```

默认从 `.private/signing.env` 读取密钥，也可使用同名环境变量。
源码：`scripts/` 和根目录底层 NPK/密码模块；原始文件：`downloads/`；中间产物：`build/`；发布输出：`publish/`。
本地激活程序、历史镜像、分析记录和工具位于忽略目录中，不会上传。

基于 [elseif/MikroTikPatch](https://github.com/elseif/MikroTikPatch) 和本地修改；保留原 LICENSE 及 toyecc 的 GPLv3 文件头。
现有 loader 补丁使其导入 memcmp 返回相等，沿用已有行为。
