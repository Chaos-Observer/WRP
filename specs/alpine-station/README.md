# alpine-station/1

独立 Rust 应用与世界服务剖面。QUIC Frame domain 绑定世界域，双向 TLS 证书登记确定 actor。每次修改使用 expected_revision 和稳定 operation。确认丢失时以原 operation 查询或原字节重试。

Join 将 actor 加入基站。Move 坐标轴范围为 [-1,1]，每个逻辑 tick 每位玩家最多移动一次。直行 250 毫米，对角线每轴 176 毫米。超出 8 米方形边界或进入基站建筑区域均拒绝。

三个校准阶段依次是风速、气压、积雪，位置固定为 Rust STATIONS。参与者可协作完成各阶段。校准距离上限 1500 毫米。Upload 只能在三阶段完成后由位于基站范围内的登记用户执行。成功后本局封存。拒绝没有持久操作回执。

复制剖面 wrp-alpine-raft-quic-alpha/1，应用 wrp-alpine-application/1，数据库标识 0x57525233，用户服务剖面 alpine-raft-host/1。使用静态登记的崩溃故障多数派。没有单宿主剖面。副本及客户端配置必须显式登记 host_profile。其他类型客户端配置均拒绝本剖面。

伴随程序仅给本机浏览器提供受限接口。通过 Describe 和多数派读屏障后选路。业务每次发送一次。QUIC TLS actor 和 Frame domain 是权威身份。当前最多 64 名玩家和 4096 项接受操作。

气象值为合成数据。此剖面没有签名传感器记录、来源取证或可验证气象结论。校准只证明登记 actor 按序提交了操作。
