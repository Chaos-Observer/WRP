# 本地三进程实验

本目录提供 Python 仿真与浏览器渲染测试，用来验证控制权交接、有限模型和用户界面。独立节点由 [Rust 工程](../crates/wrp-node/) 构建。

从仓库根执行 `python -B -m wrp_lab.test_lab` 运行基础回归。可选的 [Harbor 启动器](../tools/lab/harbor.ps1)只使用本机回环服务与独立实验数据。星城渲染资源集中在 [orbit](orbit/) 中，Three.js 授权位于 [vendor/LICENSE](orbit/vendor/LICENSE)。实验资源不进入门户或原生预览包。
