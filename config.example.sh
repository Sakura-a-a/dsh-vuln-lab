# vuln-lab 环境配置 —— 复制为 config.sh 后按你的服务器改
#   cp ~/vuln-lab/config.example.sh ~/vuln-lab/config.sh
# config.sh 已加入 .gitignore，不会被提交。

# ssh 别名（~/.ssh/config 里的 Host 名）。经跳板机的话把跳板机也配进去。
VULNLAB_SSH_HOST="my-server"            # 服务器（宿主机）的 ssh 别名
VULNLAB_SSH_JUMP=""                     # 跳板机别名；没有就留空。install.sh 会给这两个 Host 加 ControlMaster

# 容器：命令默认在哪个环境执行。留空 = 直接在宿主机跑。
# 如果你的服务器是 DinD（宿主机上 ssh <容器别名> 进容器），填容器别名：
VULNLAB_CONTAINER=""                    # 例："dind"

# 服务器上的工作根目录（CVE-GENIE 部署位置、复现产物、主链路都在这下面）
VULNLAB_ROOT="/workspace/datacon"        # 例：宿主机路径 /data/me/workspace/datacon 对应容器内 /workspace/datacon
