# WRP trial-1 本地三进程实验

## 雾岬轨道城 3D 世界

个人节点 A、B 都附带本机可运行的 WebGL 2 场景。项目自带 Three.js 模块和原创程序化纹理，访问时不依赖外部 CDN。

| 本机入口 | 内容 |
| --- | --- |
| http://127.0.0.1:8741/orbit/ | A 端星城 3D 场景 |
| http://127.0.0.1:8742/orbit/ | B 端星城 3D 场景 |
| http://127.0.0.1:8741/ | A 端 WRP 试航控制台 |
| http://127.0.0.1:8742/ | B 端 WRP 试航控制台 |

星城包含带地表夜灯和云层的行星、月球和星场、环形栖居区、承力桁架、中央枢纽、穹顶生态区、居住高塔、交通环线、太阳能阵列及多泊位星港。场景有飞船和轨道电车的实时视觉模拟。五个导航点覆盖全景、穹顶花园、中央枢纽、星港和晨光居住环。场景采用本地原创纹理与几何。

桌面端鼠标左键拖动环顾，W/A/S/D 飞行，Q/E 升降，Shift 加速，滚轮推进。触屏端拖动转向，用左下摇杆移动和右侧按钮升降。底部按钮可导航、开始星城漫游、暂停本页视觉模拟、切换纯净视野以及 HD/流畅渲染。H 回到全景，Tab 隐藏界面，P 暂停。

轨道高度、距离和城市规模是场景设定。云层、星球、城市交通与飞船目前只在浏览器内渲染。页面读取本机 A/B 身份、写入者及版本。尚未实现真实物理引擎、碰撞、多人位置同步、跨网络世界同步、AI 居民、账户资产或建筑内部场景。静态资源按白名单提供，保留原控制台和 Host、Origin、安全响应头检查。

应用与资源源码位于 `wrp_lab/orbit/`。贴图生成器在 `tools/lab/orbit_textures.py`。Three.js 许可证在 `wrp_lab/orbit/vendor/LICENSE`。

在项目根目录使用 Python 3.14 运行。PowerShell 命令将依赖保留在独立虚拟环境。

~~~powershell
python -m venv .venv-wrp
.\.venv-wrp\Scripts\python.exe -m pip install -r wrp_lab/requirements.txt
.\.venv-wrp\Scripts\python.exe -B -m wrp_lab.demo
.\.venv-wrp\Scripts\python.exe -B -m wrp_lab.test_lab -v
~~~

驱动器启动两个个人端和一个单写端。进程管道用于测试调度和地址分发，业务消息经本机回环网络。首次预留提交后 C 直接退出，驱动器用原数据库、证书和身份重启 C。胜方由事务顺序决定，另一方首次查回 UNKNOWN 或 BUSY。原请求重传后只有一个成功预留。第 17 版任务完成时已发布第 18 版，旧结果不能采用。撤销后拒绝该主体的新任务与新采用。另一人完成并采用第 18 版任务。全量和增量同步应得到相同的 7 个事件。两次完成合计 6 个测试额度。退出清理临时目录，每次启动都是新实验。

固定域 lab/trials，profile 为 wrp-trial-1。四字节大端无符号帧长，1 至 65536 字节。确定性 CBOR，文本键、字节串、文本、数组和小于 2^53 的非负整数。每次 TLS 1.3 连接只传一个请求，临时证书由驱动器交付。C 发送 profile 和 32 字节随机 nonce。双方使用预登记 Ed25519 公钥验证签名。

签名输入为确定性 CBOR 数组 [profile, "lab/trials", body]。封装为 body 和 sig。请求 body 包含 kind=request、nonce、actor 与 command。回复 body 包含 kind=reply、nonce、request 和 result，request 是原请求 body 的规范编码 SHA-256 摘要。传输重试产生新 nonce，幂等按域内 actor、op 和原命令摘要判定。回执在新会话重新签署。

| action | 额外字段 | 规则 |
| --- | --- | --- |
| Start | op、version | 当前版本，单槽位，总额 10，预留 3 |
| Publish | op、version | 当前版本加一 |
| Finish | op、task、result | 仅任务所有者提交，验证固定摘要后结算并释放名额 |
| Adopt | op、task | 校验授权、所有者、版本和完成状态 |
| Revoke | op | 禁止该主体后续 Start 和 Adopt。保留发布、查询和已承诺任务结算 |
| Lookup | op | 仅查询本主体的决定，未找到返回 UNKNOWN |
| Sync | cursor | 从 0 起，取大于游标的最多 32 条共享事件。head 是当前末端，续传用最后收到的位置 |

op 为 1 至 32 位小写 ASCII 字母、数字或连字符。task 为参与者标识、斜线和启动操作号。result 是对 ["trial", task, version] 的规范编码求 SHA-256 的原始 32 字节。格式有效的写请求连同业务拒绝均保留决定。改参数需新操作号。

仅限本地合成数据。两个脚本身份互相可见全部实验事件。未接入 QUIC、真实 AI、设备注册、完整授权链、工作节点隔离或多机复制。单个未完成任务可能一直占用槽位，取消、超时和争议处理仍待实现。
