# A7C II 六画幅机身核对与独立移除条件（工作台配套索引）

本页为电脑端工作台（`workbench/`）配套的快速核对索引；完整的固件级只读预检、多基线离线总装与 Boot-Guard v2 恢复流程请以主文档 **[docs/WORKFLOW_INDEPENDENT.md](../docs/WORKFLOW_INDEPENDENT.md)** 及 **[SAFETY.md](../SAFETY.md)** 为准。

---

## 核对主线

1. **确认固件版本与改动史**：在「设置 → 设置选项 → 版本」核对 `ILCE-7CM2` `2.01`，如实记录是否刷过第三方创意外观、快门音或视频功能（注意区分[原厂 6 个自定义外观槽位](https://helpguide.sony.net/ilc/2360/v1/zh-cn/contents/0411B_creative_look.html)与第三方固件改动）。
2. **先做个人资料与只读基线备份**：照片与可导出设置先用 [aspect6_backup.py](aspect6_backup.py) 双盘校验备份（详见 [BACKUP.md](BACKUP.md)）；固件 73 份基线文件须通过根目录 `guard/gate1/` 双份只读采集并交叉校验。
3. **只读冲突预检**：使用根目录 `aspect6/tools/preflight_baseline.py` 自动扫描本机备份与官方 `2.01` 差异；凡与 Aspect6 Hook / 代码洞 / UXC 槽位重叠，工具将返回退出码 `2`（`conflict_blocked`）阻断。
4. **离线总装与双向核验**：使用 `aspect6/tools/build_universal.py` 完成五层构建、73/73 主机双向 SHA-256 闭环与 `< 1 MiB` 逻辑写预算核验。
5. **实拍验收（全画幅单张 JPEG）**：逐一核对原厂 4 档（12 尺寸）与新增 6 档（18 尺寸，特别区分仅差 16 px 的 `21:9` 与 `2.35:1`），同时验证原有第三方功能、AF、回放、休眠唤醒与冷启动。记录模板见 [FIELD-CHECK.md](FIELD-CHECK.md)。
6. **按需单独移除**：使用同代 `rollback.ard1` 逆向差分仅撤销 Aspect6 改动并保留早先兼容的第三方功能；移除后复核新增 6 档消失且原厂 4 档正常。

> **异常处置红线**：若机身出现黑屏、反复重启、对焦/写卡异常或功能缺失，立即停止操作并保持供电，参阅 [BACKUP.md 异常处置卡](BACKUP.md#异常处置卡) 与 [SAFETY.md](../SAFETY.md)。
