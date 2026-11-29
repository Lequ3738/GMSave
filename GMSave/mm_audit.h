// GM8 Delphi MM 池锁巡检 —— 重载"未响应"的流程入口守卫（详见记忆
// gmsave-reload-hang）。**仅 Debug 构建包含**：整个模块由 _DEBUG 开关
// 控制，Release 下这里只剩空桩、mm_audit.cpp 是空翻译单元，二进制里不含任何
// 巡检/守卫代码。
//
// 池锁卡死机理：小块池表（ADDR_MM_POOL_TABLE，池记录 32 字节步长、索引步 4）
// 的锁字节在 pool+0，合法值只有 0（未持有）与 1（持有，微秒级临界区）。任何
// 池锁长期非 0 且无释放者 ⇒ 下一次该池的 alloc/free 在 GM 自己的 CAS 自旋里
// 永久死循环（free 路径 0x401CFE / alloc 路径 0x4019B3）。中/大块路径另有一把
// 全局锁（ADDR_MM_GLOBAL_LOCK）。
//
// Debug 下本模块自建一条常驻后台线程（start，随 watcher 首次启动拉起），每秒
// 扫一轮池表与全局锁，连续多次观测到同一锁非 0 即写日志与
// %TEMP%\GMSave_MMBroken.txt 标记文件（每池每进程一次）。流程入口（ForceSync）
// 用 any_stuck_sustained 做两次采样判定：同一个池的锁在两次采样里都非 0 ⇒ 不
// 可能是合法瞬时持有，直接拒绝运行，避免在已楔死的堆上再跑合并流。
//
// 主线程不参与巡检：主线程一卡，WM_TIMER 即停摆。巡检全程只读进程内存，无
// 分配、无 Delphi MM 调用，与游戏线程无竞争。
#pragma once
#include <cstdint>

namespace mm_audit {

struct StuckPool
{
    uint32_t index;      // 表索引，地址 = base + ADDR_MM_POOL_TABLE + 8*index
    uint16_t block_size; // pool+2（块尺寸，日志/标记文件用）
    uint8_t value;       // 观察到的锁字节值（非 0）
};

#ifdef _DEBUG

// 立即扫描一轮，把非 0 锁的池写入 out（最多 max 项）。
// 返回实际写入的项数（不是总命中数——守卫只关心能不能判定）。
uint32_t scan_now(StuckPool* out, uint32_t max);

// 持续判据，给流程入口守卫用（主线程）：两次采样（间隔约 25ms）里同一个池
// 的锁都非 0 ⇒ 不可能是合法瞬时持有。返回 true 时 out 填该池，同时写日志与
// %TEMP%\GMSave_MMBroken.txt 标记文件（每池每进程一次）。
bool any_stuck_sustained(StuckPool* out);

// 上一轮后台 tick 是否观测到非 0 锁；true 时 out 填那一次观测到的池（供日志）。
// O(1)，流程守卫的廉价初筛。
bool last_nonzero(StuckPool* out);

// 标记文件路径（%TEMP%\GMSave_MMBroken.txt）；无 %TEMP% 时返回空。
void marker_path(wchar_t* buf, uint32_t cch);

// 幂等启动常驻巡检线程（watcher 首次启动时调用；主线程上下文，非 DllMain）。
void start();

// 流程进行中标志，仅供巡检日志的 flow_active 字段；主线程在流程进出处同步。
void note_flow_active(bool active);

#else // !_DEBUG

// Release: the audit and its entry guard are a debug-only instrument. These
// stubs keep the call sites readable and fold away completely, so the shipped
// binary carries neither the sampling thread nor the marker-file behaviour.
inline uint32_t scan_now(StuckPool*, uint32_t) { return 0; }
inline bool any_stuck_sustained(StuckPool*) { return false; }
inline bool last_nonzero(StuckPool*) { return false; }
inline void marker_path(wchar_t*, uint32_t) {}
inline void start() {}
inline void note_flow_active(bool) {}

#endif // _DEBUG

} // namespace mm_audit
