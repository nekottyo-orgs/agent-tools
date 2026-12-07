// bash-gates の子プロセス監視 (waitid WNOWAIT + Mutex 同期) と
// 独立プロセスグループ kill (CommandExt::process_group(0) + killpg) の並行モデル。
//
// 対応するコード (bash-gates/src/main.rs):
//   - ChildState (Running / Killed / Reaped) と ChildSlot::{kill_if_running, reap_with, try_reap_with}
//   - wait_exited_no_reap (waitid P_PID WEXITED|WNOWAIT) と reset_sigchld_to_default
//   - CommandExt::process_group(0) と kill_child_process (libc::killpg + 成否に関わらず libc::kill(pid) 併用)
//
// 前提・範囲:
//   - 2 本の並列子ゲート (Child1, Child2)、Child1 が起動した孫プロセス (Grandchild1)、
//     親プロセス (Parent)、PID 再利用先の無関係プロセス (Unrelated) を扱う。
//   - SIGCHLD が SIG_IGN でないこと (実装では reset_sigchld_to_default により子起動前に SIG_DFL へ戻す)。
//     これにより、終了した子は waitid(WNOWAIT) 時点で Zombie として保持される。
//   - 孫プロセスが process_group(0) で作られた子の pgid に留まること
//     (孫が setpgid / setsid で別グループへ脱出した場合、TimeoutKillsGrandchild の前提から外れる)。
//   - 子本体が孫を旧 pgid に残したまま別グループへ移動した場合 (EvChildLeavePgid) でも、
//     kill_child_process が killpg と kill(pid) を両方発行するため子本体も孫も停止する。
//   - OS による PID 再利用は Free (reap 済み) の後にのみ起こりうる。
//
// 対象外の範囲:
//   - 孫自身が別グループへ移動した場合の孫停止 (前提外)。
//   - waiter スレッドの猶予超過による detach、D 状態による停止遅延、スレッド起動失敗時のクリーンアップ、
//     TempDir の Drop による一時領域削除。
//
// 検証コマンド (Alloy 6.2.0):
//   java -jar <alloy.jar> exec -f -t text -o <out> bash-gates/alloy/procgroup.als
//
// 期待する結果:
//   check NoKillAfterReap            -> UNSAT
//   check NoKillOnReusedPid          -> UNSAT
//   check AtMostOnceKill             -> UNSAT
//   check NoCrossGroupKill           -> UNSAT
//   check TimeoutKillsGrandchild     -> UNSAT
//   check TimeoutKillsChild          -> UNSAT
//   run   showRaceExitThenTimeout    -> SAT
//   run   showRaceTimeoutThenWait    -> SAT
//   run   showGrandchildKilled       -> SAT
//   run   showSplitChildKilled       -> SAT
//   run   showTryReapFallback        -> SAT

module procgroup

open util/ordering[Step]

abstract sig Pgid {}
one sig ParentPgid, Pgid1, Pgid2, OtherPgid extends Pgid {}

abstract sig Child {}
one sig Child1, Child2 extends Child {}

fun childPgid[c: Child] : one Pgid {
  c = Child1 implies Pgid1 else Pgid2
}

abstract sig OsPidState {}
one sig Alive, Zombie, Free, Reused extends OsPidState {}

abstract sig SlotState {}
one sig SRunning, SKilled, SReaped extends SlotState {}

abstract sig Event {}
one sig EvInit, EvChildExit, EvChildLeavePgid, EvWaitObserve, EvWaitReap, EvTryReap, EvTimeoutKill, EvPidReuse, EvGrandchildExit extends Event {}

sig Step {
  osState         : Child -> one OsPidState,
  slotState       : Child -> one SlotState,
  waitObserved    : set Child,
  childLeftPgid   : set Child,  // 孫を旧 pgid に残したまま別 pgid へ移動した子
  grandchildAlive : lone Child, // Child1 に属する孫の生存を表す (Child1 のみ持ちうる)
  parentAlive     : one Bool,
  ev              : one Event,
  evChild         : lone Child,
  killTarget      : lone Pgid,  // このステップで killpg を送った pgid
  killPidTarget   : lone Child, // このステップで kill(pid) を送った子
  hitReused       : set Child,  // PID 再利用済みの無関係プロセスを誤爆した子
  killCount       : Child -> one Int
}

abstract sig Bool {}
one sig True, False extends Bool {}

pred init[s: Step] {
  all c: Child {
    s.osState[c] = Alive
    s.slotState[c] = SRunning
    s.killCount[c] = 0
  }
  no s.waitObserved
  no s.childLeftPgid
  s.grandchildAlive = Child1
  s.parentAlive = True
  s.ev = EvInit
  no s.evChild
  no s.killTarget
  no s.killPidTarget
  no s.hitReused
}

// 各ステップで起こる 1 つの遷移
pred step[s, sNext: Step] {
  // 1. 子が自発的に終了し、未 reap の Zombie になる (まだ Free ではない)
  (some c: Child |
    s.osState[c] = Alive and
    sNext.ev = EvChildExit and sNext.evChild = c and
    sNext.osState = s.osState ++ (c -> Zombie) and
    sNext.slotState = s.slotState and
    sNext.waitObserved = s.waitObserved and
    sNext.childLeftPgid = s.childLeftPgid and
    sNext.grandchildAlive = s.grandchildAlive and
    sNext.parentAlive = s.parentAlive and
    no sNext.killTarget and
    no sNext.killPidTarget and
    sNext.hitReused = s.hitReused and
    sNext.killCount = s.killCount
  )
  or
  // 1b. 子本体が (孫を旧 pgid に残したまま) 別 pgid (OtherPgid) へ移動する
  (some c: Child |
    s.osState[c] = Alive and
    c not in s.childLeftPgid and
    sNext.ev = EvChildLeavePgid and sNext.evChild = c and
    sNext.osState = s.osState and
    sNext.slotState = s.slotState and
    sNext.waitObserved = s.waitObserved and
    sNext.childLeftPgid = s.childLeftPgid + c and
    sNext.grandchildAlive = s.grandchildAlive and
    sNext.parentAlive = s.parentAlive and
    no sNext.killTarget and
    no sNext.killPidTarget and
    sNext.hitReused = s.hitReused and
    sNext.killCount = s.killCount
  )
  or
  // 2. waitid(WEXITED | WNOWAIT): Zombie を観測するが reap しない (osState は Zombie のまま)
  (some c: Child |
    s.osState[c] = Zombie and
    c not in s.waitObserved and
    sNext.ev = EvWaitObserve and sNext.evChild = c and
    sNext.osState = s.osState and
    sNext.slotState = s.slotState and
    sNext.waitObserved = s.waitObserved + c and
    sNext.childLeftPgid = s.childLeftPgid and
    sNext.grandchildAlive = s.grandchildAlive and
    sNext.parentAlive = s.parentAlive and
    no sNext.killTarget and
    no sNext.killPidTarget and
    sNext.hitReused = s.hitReused and
    sNext.killCount = s.killCount
  )
  or
  // 3. reap_with (ロック内): wait(pid) による reap (Zombie -> Free) と SReaped 遷移を同時に行う
  (some c: Child |
    c in s.waitObserved and
    s.osState[c] = Zombie and
    s.slotState[c] != SReaped and
    sNext.ev = EvWaitReap and sNext.evChild = c and
    sNext.osState = s.osState ++ (c -> Free) and
    sNext.slotState = s.slotState ++ (c -> SReaped) and
    sNext.waitObserved = s.waitObserved and
    sNext.childLeftPgid = s.childLeftPgid and
    sNext.grandchildAlive = s.grandchildAlive and
    sNext.parentAlive = s.parentAlive and
    no sNext.killTarget and
    no sNext.killPidTarget and
    sNext.hitReused = s.hitReused and
    sNext.killCount = s.killCount
  )
  or
  // 3b. try_reap_with (ロック内): waitid(WNOWAIT) 未確認時の非ブロッキング try_wait で Zombie を回収し SReaped へ移す
  (some c: Child |
    s.osState[c] = Zombie and
    s.slotState[c] != SReaped and
    sNext.ev = EvTryReap and sNext.evChild = c and
    sNext.osState = s.osState ++ (c -> Free) and
    sNext.slotState = s.slotState ++ (c -> SReaped) and
    sNext.waitObserved = s.waitObserved and
    sNext.childLeftPgid = s.childLeftPgid and
    sNext.grandchildAlive = s.grandchildAlive and
    sNext.parentAlive = s.parentAlive and
    no sNext.killTarget and
    no sNext.killPidTarget and
    sNext.hitReused = s.hitReused and
    sNext.killCount = s.killCount
  )
  or
  // 4. kill_if_running (ロック内): timeout 側の処理
  (some c: Child |
    sNext.ev = EvTimeoutKill and sNext.evChild = c and
    sNext.waitObserved = s.waitObserved and
    sNext.childLeftPgid = s.childLeftPgid and
    sNext.parentAlive = s.parentAlive and // ParentPgid は別グループなので影響を受けない
    (
      s.slotState[c] = SRunning implies (
        let pg = childPgid[c] |
        // killpg の成否に関わらず kill(pid) も併用して発行する
        sNext.killTarget = pg and
        sNext.killPidTarget = c and
        sNext.slotState = s.slotState ++ (c -> SKilled) and
        sNext.killCount = s.killCount ++ (c -> plus[s.killCount[c], 1]) and
        // 子が別 pgid へ移っていても kill(pid) により Alive なら Zombie になる (Zombie なら無害な no-op)
        (s.osState[c] = Alive implies sNext.osState = s.osState ++ (c -> Zombie) else sNext.osState = s.osState) and
        // 同じ pgid にいる孫も killpg により同時に SIGKILL で終了する (他の子の pgid には届かない)
        (c = Child1 implies no sNext.grandchildAlive else sNext.grandchildAlive = s.grandchildAlive) and
        // もし OS 上で PID が再利用されていたら誤爆として記録する
        (s.osState[c] = Reused implies sNext.hitReused = s.hitReused + c else sNext.hitReused = s.hitReused)
      ) else (
        // SKilled または SReaped の場合は killpg も kill(pid) も送らない (no-op)
        no sNext.killTarget and
        no sNext.killPidTarget and
        sNext.slotState = s.slotState and
        sNext.killCount = s.killCount and
        sNext.osState = s.osState and
        sNext.grandchildAlive = s.grandchildAlive and
        sNext.hitReused = s.hitReused
      )
    )
  )
  or
  // 5. OS が Free (reap 済み) の PID を無関係なプロセスへ再利用する
  (some c: Child |
    s.osState[c] = Free and
    sNext.ev = EvPidReuse and sNext.evChild = c and
    sNext.osState = s.osState ++ (c -> Reused) and
    sNext.slotState = s.slotState and
    sNext.waitObserved = s.waitObserved and
    sNext.childLeftPgid = s.childLeftPgid and
    sNext.grandchildAlive = s.grandchildAlive and
    sNext.parentAlive = s.parentAlive and
    no sNext.killTarget and
    no sNext.killPidTarget and
    sNext.hitReused = s.hitReused and
    sNext.killCount = s.killCount
  )
  or
  // 6. 孫プロセスが自発的に終了する
  (some s.grandchildAlive and
    sNext.ev = EvGrandchildExit and no sNext.evChild and
    sNext.osState = s.osState and
    sNext.slotState = s.slotState and
    sNext.waitObserved = s.waitObserved and
    sNext.childLeftPgid = s.childLeftPgid and
    no sNext.grandchildAlive and
    sNext.parentAlive = s.parentAlive and
    no sNext.killTarget and
    no sNext.killPidTarget and
    sNext.hitReused = s.hitReused and
    sNext.killCount = s.killCount
  )
}

fact Trace {
  init[first]
  all s: Step - last | step[s, s.next]
}

// 性質 1: SReaped の状態で killpg / kill(pid) が発行されることは絶対にない
assert NoKillAfterReap {
  all s: Step - last |
    let sNext = s.next |
      (sNext.ev = EvTimeoutKill and (some sNext.killTarget or some sNext.killPidTarget)) implies
        s.slotState[sNext.evChild] != SReaped
}
check NoKillAfterReap for 8 but 4 Int

// 性質 2: Free (reap 済み) や Reused (再利用済み) の PID に killpg / kill(pid) が飛ぶことはない
assert NoKillOnReusedPid {
  all s: Step - last |
    let sNext = s.next |
      (no s.hitReused) and
      ((sNext.ev = EvTimeoutKill and (some sNext.killTarget or some sNext.killPidTarget)) implies
        s.osState[sNext.evChild] in (Alive + Zombie))
}
check NoKillOnReusedPid for 8 but 4 Int

// 性質 3: 各子に対する kill 発行は高々 1 回しか送られない
assert AtMostOnceKill {
  all s: Step, c: Child | s.killCount[c] <= 1
}
check AtMostOnceKill for 8 but 4 Int

// 性質 4: ある子の timeout kill が別の子や親の pgid を標的にすることはない
assert NoCrossGroupKill {
  all s: Step |
    (some s.killTarget or some s.killPidTarget) implies (
      s.killTarget = childPgid[s.evChild] and
      s.killPidTarget = s.evChild and
      s.killTarget != ParentPgid and
      (all other: Child - s.evChild | s.killTarget != childPgid[other]) and
      s.parentAlive = True
    )
}
check NoCrossGroupKill for 8 but 4 Int

// 性質 5: Child1 が timeout kill (SKilled) された後は、孫プロセスも必ず終了している
assert TimeoutKillsGrandchild {
  all s: Step |
    s.slotState[Child1] = SKilled implies no s.grandchildAlive
}
check TimeoutKillsGrandchild for 8 but 4 Int

// 性質 6: 子が孫を旧 pgid に残して別 pgid へ移動していても、SKilled 後は子本体も Alive のまま残らない
assert TimeoutKillsChild {
  all s: Step, c: Child |
    s.slotState[c] = SKilled implies s.osState[c] != Alive
}
check TimeoutKillsChild for 8 but 4 Int

// 到達可能性 (空虚に真でないことの確認):
// ケース A: Child1 が自発終了 → waitid(WNOWAIT) → reap → PID 再利用 → 後から timeout 発火 (kill されない)
pred showRaceExitThenTimeout {
  some s1, s2, s3: Step |
    lt[s1, s2] and lt[s2, s3] and
    s1.ev = EvWaitReap and s1.evChild = Child1 and
    s2.ev = EvPidReuse and s2.evChild = Child1 and
    s3.ev = EvTimeoutKill and s3.evChild = Child1 and no s3.killTarget
}
run showRaceExitThenTimeout for 8 but 4 Int

// ケース B: Child1 が自発終了 → waitid(WNOWAIT) → 先に timeout 発火 (まだ Zombie なので安全に kill) → reap
pred showRaceTimeoutThenWait {
  some s1, s2, s3: Step |
    lt[s1, s2] and lt[s2, s3] and
    s1.ev = EvWaitObserve and s1.evChild = Child1 and
    s2.ev = EvTimeoutKill and s2.evChild = Child1 and some s2.killTarget and
    s3.ev = EvWaitReap and s3.evChild = Child1
}
run showRaceTimeoutThenWait for 8 but 4 Int

// ケース C: Child1 が timeout し、孫 (Child1 の pgid) を道連れに終了、Child2 は独立して生存し正常終了
pred showGrandchildKilled {
  some s: Step |
    s.slotState[Child1] = SKilled and
    no s.grandchildAlive and
    s.slotState[Child2] = SReaped and
    s.killCount[Child2] = 0
}
run showGrandchildKilled for 8 but 4 Int

// ケース C2: Child1 が孫を旧 pgid に残して別 pgid へ移動した後に timeout し、Child1 本体も孫も両方終了する
pred showSplitChildKilled {
  some s1, s2: Step |
    lt[s1, s2] and
    s1.ev = EvChildLeavePgid and s1.evChild = Child1 and
    s2.ev = EvTimeoutKill and s2.evChild = Child1 and
    s2.osState[Child1] = Zombie and
    no s2.grandchildAlive
}
run showSplitChildKilled for 8 but 4 Int

// ケース D: waitid(WNOWAIT) 未確認経路で try_reap_with が回収した後、timeout 発火しても kill されない
pred showTryReapFallback {
  some s1, s2, s3: Step |
    lt[s1, s2] and lt[s2, s3] and
    s1.ev = EvTryReap and s1.evChild = Child1 and
    s2.ev = EvPidReuse and s2.evChild = Child1 and
    s3.ev = EvTimeoutKill and s3.evChild = Child1 and no s3.killTarget
}
run showTryReapFallback for 8 but 4 Int
