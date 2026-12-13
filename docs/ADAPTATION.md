# A7C II 六画幅跨机身适配现状与验证路线

本文档说明 Aspect6 如何从早期单台开发机解耦为面向全体 **Sony α7C II（ILCE-7CM2，固件 `2.01`）** 的多基线离线构建架构，以及后续推进到多台实体机身验证的明确门槛。

**[返回仓库主页](../README.md)** · **[防变砖安全规范](../SAFETY.md)** · **[独立注入工作流](WORKFLOW_INDEPENDENT.md)** · **[电脑端工作台](../workbench/README.md)**

---

## 一、 为什么必须按基线分流（而非一刀切）

早期开发机在开发 Aspect6 之前已刷入 6 组第三方创意外观，导致其 `appFw.so`、`cpapp-b.bin`、`image_00_32_IPSX.uxc` 及 68 份 `string_*.uxc` 均与纯原厂 `2.01` 存在哈希差异。如果直接把开发机补丁套用到其他机身，要么因预像不匹配报错，要么覆盖掉用户原有的第三方改动。

经过完整比对纯原厂 `2.01` 全部 73 份目标文件，目前已完成三套清晰解耦的离线 Profile：

| Profile | 适用机身 | 第三方依赖 | 技术验证结论 |
| :--- | :--- | :--- | :--- |
| **`stock_201`** | 纯原厂 `ILCE-7CM2` `2.01`（无第三方补丁） | **零依赖** | AP 45/45 Hook、CP 14/14 Hook + 3 处代码洞、3,511 原厂图标与 68 国语言库 100% 零冲突；已完成 73/73 主机双向 SHA-256 与 Sony `4.9.337-scel+` 真核 QEMU 端到端验证 |
| **`dev_custom_looks_201`** | 原开发机 `2.01`（含 6 组创意外观） | 兼容保留既有 6 组外观 | 100% 向后兼容原有构建与回归套件 |
| **`custom_201`** | 已刷其他第三方功能的 `2.01` 机身 | 仅接受**零冲突**组合 | 通过 `preflight_baseline.py` 对比本机备份与官方 `2.01`，精确计算既有 diff 区间；凡与 Aspect6 Hook/代码洞/槽位重叠立即返回退出码 `2` 阻断，无重叠时在前向与回滚双方向逐字节保留原功能 |

> **关键发现**：Aspect6 全部 AArch64 / Thumb-2 / ARM 补丁载荷本身**零改动**即可原生适配纯原厂 `2.01`，无需为不同基线维护多套汇编源码。

---

## 二、 面向不同机主的分流建议

| 机主现状 | 推荐入口 | 禁止行为 |
| :--- | :--- | :--- |
| **只想体验 6 种画幅构图，不想折腾固件** | 使用 [workbench/](../workbench/README.md) 离线预览/裁切 JPEG，或导出官方自定义网格线 PNG | 勿为体验构图而尝试修改固件 |
| **纯原厂 `2.01` 开发者 / 研究者** | 使用 `preflight_baseline.py` 与 `build_universal.py --profile stock_201` 完成离线构建与 QEMU 演练 | 勿跳过双份只读备份，勿套用他机备份 |
| **已刷创意外观 / 快门音 / Open Gate 等第三方功能** | 必须传入 `--official-dir` 运行 `preflight_baseline.py` 做自动化冲突扫描 | 遇 `conflict_blocked` 严禁强刷，也不要为测试盲目卸载既有功能 |
| **其他机型或其他固件版本（非 `2.01`）** | 仅使用电脑端工作台；需新建对应固件偏移映射后再评估 | 严禁跨固件版本套用 `2.01` 补丁，勿为此盲目升降级 |
| **机身已异常或疑似中断写入** | 保持供电并记录最后状态，参阅 [workbench/BACKUP.md](../workbench/BACKUP.md#异常处置卡) | 勿反复拔电、格式化存储卡或补刷其他文件 |

---

## 三、 从离线验证走向实体机多机发布的门槛

虽然 `stock_201` 与 `custom_201` 已在离线和 Sony 真核 QEMU 中闭环，但**尚未具备面向普通机主公开分发一键安装包的条件**。后续按以下分组顺序推进实体机验收，每组均须保留独立证据，缺失项如实标注：

1. **第一组：纯原厂 `2.01` 实体机首轮闭环**
   - 在来源明确的纯原厂 `ILCE-7CM2` `2.01` 上完成 Gate 1 双份只读采样、离线构建、受控实机写入、12 档原厂 + 18 档新增全画幅直出实拍验收、WBI 休眠唤醒与同代 `rollback.ard1` 单独移除复核。
   - 建议由独立第二台纯原厂机身复核同一流程后再讨论扩大范围。
2. **第二组：多地区 / 多菜单语言验证**
   - 确认不同销售地区机身与横/竖屏 68 国语言长标签、回放与取景表现一致（菜单文字正常不能替代成片与回滚验证）。
3. **第三组：第三方组合独立立项**
   - 针对「仅创意外观」「叠加快门音」「叠加视频补丁」等组合分别记录 `preflight_report.json`、并存实拍验收与单独移除后的原有功能复核，不把单一组合的通过结论泛化到其他组合。
4. **未关闭的物理风险持续追踪**
   - 明确披露 P0-01（Linux 启动前覆盖 `cpapp-b.bin` / `av-cam.bin` 时的物理掉电撕裂）与真实 Flash 擦写放大边界，不在文档中掩盖或弱化风险。

---

## 四、 官方参考资料

- [Sony ILCE-7CM2 机身版本核对指南](https://helpguide.sony.net/ilc/2360/v1/zh-cn/contents/202h_version.html) · [亚太版 2.01 官方固件说明](https://www.sony-asia.com/electronics/support/software/00301104)
- [静态照片纵横比](https://helpguide.sony.net/ilc/2360/v1/zh-cn/contents/0404B_aspect_ratio.html) · [静态照片标记显示](https://helpguide.sony.net/ilc/2360/v1/zh-cn/contents/231h_marker_display_still.html) · [机内裁切](https://helpguide.sony.net/ilc/2360/v1/zh-cn/contents/201h_crop.html) · [原厂 JPEG 影像尺寸表](https://helpguide.sony.net/ilc/2360/v1/zh-cn/contents/0404M_jpeg_image_size.html)
- [Sony Camera Remote SDK](https://support.d-imaging.sony.co.jp/app/sdk/en/index.html)（可用于辅助自动化实拍验收，不提供新增原生纵横比接口）
