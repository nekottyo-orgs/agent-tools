module transcript

// hook-dispatcher の transcript 差分読み (ADR-388)。
// 抽出 (fold) は「読んだ行の列そのもの」にする。列が一致すればどんな fold の結果も一致する。
// 行は改行まで書けた lines と、書きかけの tail に分ける。書きかけと書き終えた行は同じ atom で表し、
// 読み終えた位置の直前の内容 (win) だけでは途中の行を見分けられない状況を残す。

enum Variant { Correct, PersistPartial, NoCheck, SplitWrite }

sig Line {}
sig Inode {}

one sig Disk {
  var inode: one Inode,
  var lines: Int -> lone Line,
  var tail: lone Line,
  var seen: set Line
}

// 保存 state と、各 Stop が書こうとしている値の形
abstract sig Holder {
  var ino: lone Inode,
  var off: one Int,
  var win: lone Line,
  var folded: Int -> lone Line
}
one sig Store extends Holder {}
sig Stop extends Holder {}

pred contiguous[s: Int -> Line] { all i: s.Line | i >= 0 and (i = 0 or minus[i, 1] in s.Line) }

fun bytes[]: Int -> Line { Disk.lines + ((#Disk.lines) -> Disk.tail) }
fun prefix[s: Int -> Line, k: Int]: Int -> Line { { i: Int, l: Line | i -> l in s and i >= 0 and i < k } }
fun between[s: Int -> Line, from, to: Int]: Int -> Line { { i: Int, l: Line | i -> l in s and i >= from and i < to } }

pred valid[h: Holder, v: Variant] {
  some h.ino
  v = NoCheck or (h.ino = Disk.inode and (h.off = 0 or h.win = bytes[][minus[h.off, 1]]))
}
fun startOff[v: Variant]: Int { valid[Store, v] => Store.off else 0 }
fun startFold[v: Variant]: Int -> Line { valid[Store, v] => Store.folded else (none -> none) }
// この Stop が gate の判定に使う列: 保存分 + 増えた完結行 + 書きかけ行 (保存しない)
fun judged[v: Variant]: Int -> Line { startFold[v] + between[bytes[], startOff[v], plus[#Disk.lines, 1]] }

pred keep[h: Holder] { h.ino' = h.ino and h.off' = h.off and h.win' = h.win and h.folded' = h.folded }
pred keepDisk[] { Disk.inode' = Disk.inode and Disk.lines' = Disk.lines and Disk.tail' = Disk.tail }

// 読んで、途中保存を含む任意の行境界 k までを保存候補にする
pred read[p: Stop, v: Variant] {
  keepDisk[]
  all h: Holder - p | keep[h]
  some k: Int {
    k >= startOff[v]
    (k <= #Disk.lines) or (v = PersistPartial and some Disk.tail and k = plus[#Disk.lines, 1])
    p.off' = k
    p.ino' = Disk.inode
    p.win' = bytes[][minus[k, 1]]
    // 書きかけ行は parse できないので抽出には入らない
    p.folded' = startFold[v] + between[Disk.lines, startOff[v], k]
  }
}

// 一時ファイルからの rename。SplitWrite は位置と抽出結果を別々に書く
pred save[p: Stop, v: Variant] {
  some p.ino
  keepDisk[]
  all h: Holder - Store | keep[h]
  v != SplitWrite => {
    Store.ino' = p.ino and Store.off' = p.off and Store.win' = p.win and Store.folded' = p.folded
  } else {
    (Store.ino' = p.ino and Store.off' = p.off and Store.win' = p.win and Store.folded' = Store.folded)
    or (Store.ino' = Store.ino and Store.off' = Store.off and Store.win' = Store.win and Store.folded' = p.folded)
  }
}

// 前提: 追記される行は過去に無かった内容を持つ (各行が uuid と時刻を持つ)
pred append[] {
  Disk.inode' = Disk.inode
  // 新しい完結行、書きかけの開始、書きかけの完了
  (no Disk.tail and some l: Line - Disk.seen | Disk.lines' = Disk.lines + ((#Disk.lines) -> l) and no Disk.tail')
  or (no Disk.tail and some Disk.tail' and Disk.tail' not in Disk.seen and Disk.lines' = Disk.lines)
  or (some Disk.tail and Disk.lines' = Disk.lines + ((#Disk.lines) -> Disk.tail) and no Disk.tail')
  all h: Holder | keep[h]
}

// 置き換え (別 inode) と、同じ inode の切り詰め・書き直し。
// 前提: 書き直しの後も inode と直前の内容が一致する保存値は、そこまでの全行も一致する。
// 直前の窓より手前だけを同じ長さで書き換える操作は検出の対象外
pred rewrite[] {
  Disk.lines' != Disk.lines or Disk.inode' != Disk.inode or Disk.tail' != Disk.tail
  all h: Holder | keep[h]
  after all h: Holder |
    (some h.ino and h.ino = Disk.inode and (h.off = 0 or h.win = bytes[][minus[h.off, 1]]))
      implies h.folded = prefix[Disk.lines, h.off]
}

pred idle[] { keepDisk[] and all h: Holder | keep[h] }

pred behavior[v: Variant] {
  no Disk.lines and no Disk.tail
  all h: Holder | no h.ino and h.off = 0 and no h.win and no h.folded
  // 4 bit の Int が溢れない範囲に行数を抑える
  always (contiguous[Disk.lines] and Disk.lines.Line in 0 + 1 + 2)
  no Disk.seen
  always Disk.seen' = Disk.seen + Disk.lines'[Int] + Disk.tail'
  always (
    append[] or rewrite[] or idle[]
    or (some p: Stop | read[p, v] or save[p, v])
  )
}

// 性質 1: 次に使われる保存値は、今のファイルの行境界までの抽出と一致する
pred storeIsPrefixFold[v: Variant] {
  always (valid[Store, v] implies (Store.off <= #Disk.lines and Store.folded = prefix[Disk.lines, Store.off]))
}
// 性質 2: どの Stop の判定入力も、その時点の全行読みと一致する
pred judgedMatchesFull[v: Variant] {
  always ((some p: Stop | read[p, v]) implies judged[v] = bytes[])
}

assert savedStateIsPrefixFold { behavior[Correct] implies storeIsPrefixFold[Correct] }
assert judgmentEqualsFullParse { behavior[Correct] implies judgedMatchesFull[Correct] }
assert partialLineMayBePersisted { behavior[PersistPartial] implies judgedMatchesFull[PersistPartial] }
assert identityCheckMayBeSkipped { behavior[NoCheck] implies judgedMatchesFull[NoCheck] }
assert offsetAndFoldMayBeSplit { behavior[SplitWrite] implies judgedMatchesFull[SplitWrite] }

check savedStateIsPrefixFold for 3 but 3 Line, 2 Stop, 4 Int, 6 steps expect 0
check judgmentEqualsFullParse for 3 but 3 Line, 2 Stop, 4 Int, 6 steps expect 0
check partialLineMayBePersisted for 3 but 3 Line, 2 Stop, 4 Int, 6 steps expect 1
check identityCheckMayBeSkipped for 3 but 3 Line, 2 Stop, 4 Int, 6 steps expect 1
check offsetAndFoldMayBeSplit for 3 but 3 Line, 2 Stop, 4 Int, 6 steps expect 1

// 保存分から再開できる
run resumes {
  behavior[Correct]
  eventually ((some p: Stop | read[p, Correct]) and startOff[Correct] > 0 and #Disk.lines > startOff[Correct])
} for 3 but 3 Line, 2 Stop, 4 Int, 6 steps expect 1

// 並行する Stop の古い保存が、新しい保存を後から上書きする
run olderSaveWins {
  behavior[Correct]
  eventually (some p: Stop | save[p, Correct] and Store.off' < Store.off)
} for 3 but 3 Line, 2 Stop, 4 Int, 6 steps expect 1

// 書き直しを検出して全行読みに戻る
run rewriteFallsBack {
  behavior[Correct]
  eventually (some Store.ino and not valid[Store, Correct] and some Disk.lines and some p: Stop | read[p, Correct])
} for 3 but 3 Line, 2 Stop, 4 Int, 6 steps expect 1
