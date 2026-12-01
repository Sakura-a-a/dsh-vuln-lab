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

# ---- 可选：阶段看门狗上限（分钟）----
# DSH 不限制子智能体的步数/时长，插件按阶段设墙钟上限，超时就取消流水线（再跑一次会从断点由下一个角色接手）。
# 默认值按 DeepSeek V4.1 Flash 实测：Analyzer 15 / Generator 15 / Builder 20 / Validator 15 / Solver 15 /
# Patcher 15 / Critic 12 / Packager 10；辅助 agent（续跑提取、收卷、产物检查）5；整条流水线 120。
# 模型慢就整体放大，模型快可以缩小：
#VULNLAB_BUDGET_SCALE=1.5                 # 整体缩放默认值（0.5 = 全部减半）
#VULNLAB_BUDGET_BUILDER=30                # 单独覆盖某阶段（不受 SCALE 影响）；键名 = 阶段名大写
#VULNLAB_BUDGET_HELPER=8                  # 辅助 agent
#VULNLAB_BUDGET_TOTAL=240                 # 整条流水线总上限
# 命令行也可以只对本次调整：/vuln-lab CVE-XXXX --scale 1.5   --budget Builder=30,Critic=20   --redo 2

