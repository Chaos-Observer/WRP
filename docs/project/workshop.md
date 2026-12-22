# WRP Workshop 0.1.0a1

个人工坊是一个单用户、本机持久化的参考实现，支持 Python 3.10+。无需联网、服务器或额外运行依赖。首次运行使用全新目录，保存在其中的 workshop.db 由操作系统文件权限保护。

~~~sh
python -m pip install .
wrp --world my-port init
wrp --world my-port craft hull-01 --epoch 1
wrp --world my-port task hull-01
wrp --world my-port finish hull-01
wrp --world my-port status
wrp --world my-port history
~~~

直接在源码根目录运行时可以用 `python -m wrp` 代替 `wrp`。每个命令是独立进程，返回 JSON。退出后对原目录执行 status，world 和 actor 不变，panels 包含 hull-01。三份合金经过预留和完成两次事件，生成一块舱板。产物的唯一引用由 world 与操作键共同确定。复制文件只创建另一个本地副本，没有跨世界使用权。

## 断线、重试与撤销

- 重试 craft 时保持原操作键与原代次。它返回最初的预留决定，即使后来已经完成。用 task 获取当前终态。更改同一键的请求内容会得到 ID_CONFLICT。
- finish 和 cancel 只对未决任务生效。重复或互相竞争时返回已经生效的状态。检查 state 判断是否达成期望。
- revoke --epoch 1 撤销第一代并在同一事务释放尚在预留的材料。重复撤销不会影响第二代。新任务使用新操作键和当前 epoch。已完成产物保留。history 只显示制作决定与变化，代次从 status 读取。
- 命令成功返回 0，初始制作拒绝或任务未知返回 1，输入或存储错误返回 2。只在新目录执行 init，禁止覆盖已有工作区。
- 本地调用方拥有整个目录的权限，操作代次只用于测试撤权顺序。随机标识不证明用户身份。尚无真实账户、设备认证、后台任务或跨节点复制。请勿存放真实资产或向远程用户开放文件。

## Python 入口

~~~python
from wrp import Workshop

port = Workshop.create("my-second-port")
receipt = port.craft("roof-01", epoch=1)
if receipt["decision"] == "RESERVED":
    port.finish("roof-01")
print(Workshop("my-second-port").status())
~~~

## 构建和复核

在仓库根目录构建，构建环境需要 setuptools 77 或更高版本。构建时 pip 可能联网获取构建依赖。将 wheel 复制到已有 Python 和 pip 的设备后可离线安装。

~~~sh
python -m pip wheel --no-deps --wheel-dir artifacts .
python tools/check_wheel.py artifacts/wrp_workshop-0.1.0a1-py3-none-any.whl
python -m pip install --no-index --no-deps artifacts/wrp_workshop-0.1.0a1-py3-none-any.whl
~~~

运行 python conformance/review/check_workshop.py 验证本地操作。签名实验与工坊共用库存事务，但请求格式、身份和数据库各自独立。仅在本机磁盘使用，勿将正在运行的数据库文件放入文件同步服务。版本号 0.1.0a1 仅标识这个包。
