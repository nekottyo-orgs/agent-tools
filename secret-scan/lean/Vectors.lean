/-
目的: DiffParser.lean のモデル (`runParser`) に入力を流し、結果を secret-scan/lean/vectors.txt に書く。
      secret_scan.rs の #[cfg(test)] がこれを読み、Rust の `parse_diff` と 1 件ずつ比べる。

形式: 1 行 1 件、タブ区切り (`\t`)。文字列は `=` + hex。Option String の none は `-`。
  `v <diff_hex> ERR`
  `v <diff_hex> OK <n_added> [<file_hex> <line> <content_hex>]* <n_bin> [<file_opt_hex> <rule>]*`
    (`rule`: `binary-file` | `git-binary-patch`)

実行: repo root で
  d=$(mktemp -d) && lean -R secret-scan/lean -o "$d/DiffParser.olean" secret-scan/lean/DiffParser.lean && \
    LEAN_PATH="$d" lean --run secret-scan/lean/Vectors.lean && rm -rf "$d"
-/
import DiffParser

open SecretScan

def bytesOf (s : String) : List UInt8 := s.toUTF8.toList

def hex (s : String) : String :=
  (bytesOf s).foldl
    (fun acc x => (acc.push (Nat.digitChar (x.toNat / 16))).push (Nat.digitChar (x.toNat % 16)))
    "="

def optHex : Option String → String
  | none => "-"
  | some s => hex s

def ruleStr : BinaryRule → String
  | .binaryFile => "binary-file"
  | .gitBinaryPatch => "git-binary-patch"

structure Case where
  raw : String
  toks : List Line

def renderCase (c : Case) : String :=
  match runParser c.toks with
  | .error _ => s!"v\t{hex c.raw}\tERR"
  | .ok st =>
      let addedToks := st.added.flatMap fun a => [hex a.file, toString a.line, hex a.content]
      let binToks := st.binaries.flatMap fun b => [optHex b.file, ruleStr b.rule]
      "\t".intercalate (["v", hex c.raw, "OK", toString st.added.length] ++ addedToks ++
        [toString st.binaries.length] ++ binToks)

def cases : List Case :=
  [ -- 1. 空 diff
    { raw := "", toks := [] }
  , -- 2. 通常の 1 ファイル追加 (synthetic header)
    { raw := "+++ b/f.md\n@@ -0,0 +1,2 @@\n+one\n+two\n"
    , toks := [.plusHeader (some "f.md") "++ b/f.md", .hunkHeader 1 0 2, .plusLine "one", .plusLine "two"] }
  , -- 3. 実 git diff (複数ファイル)
    { raw := "diff --git a/a.md b/a.md\n--- /dev/null\n+++ b/a.md\n@@ -0,0 +1 @@\n+one\ndiff --git a/b.md b/b.md\n--- a/b.md\n+++ b/b.md\n@@ -1,1 +1,1 @@\n-old\n+new\n"
    , toks := [ .diffGit (some "a.md"), .minusHeader, .plusHeader (some "a.md") "++ b/a.md", .hunkHeader 1 0 1, .plusLine "one"
              , .diffGit (some "b.md"), .minusHeader, .plusHeader (some "b.md") "++ b/b.md", .hunkHeader 1 1 1, .minusLine, .plusLine "new" ] }
  , -- 4. SS-4: バイナリ追加 (.env)
    { raw := "diff --git a/.env b/.env\nnew file mode 100644\nindex 0000000..db12d84\nBinary files /dev/null and b/.env differ\n"
    , toks := [.diffGit (some ".env"), .extNew, .extOther, .binaryDiffer (some ".env")] }
  , -- 5. SS-4: バイナリ変更 (.p12)
    { raw := "diff --git a/cert.p12 b/cert.p12\nindex 1111111..2222222 100644\nBinary files a/cert.p12 and b/cert.p12 differ\n"
    , toks := [.diffGit (some "cert.p12"), .extOther, .binaryDiffer (some "cert.p12")] }
  , -- 6. SS-4: バイナリ削除 (must pass)
    { raw := "diff --git a/old.p12 b/old.p12\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/old.p12 and /dev/null differ\n"
    , toks := [.diffGit (some "old.p12"), .extDeleted, .extNullNewIndex, .binaryDiffer none] }
  , -- 7. SS-4: GIT binary patch 追加
    { raw := "diff --git a/.env b/.env\nnew file mode 100644\nindex 0000000000000000000000000000000000000000..1111111111111111111111111111111111111111\nGIT binary patch\nliteral 12\nTcmc~u\n\n"
    , toks := [.diffGit (some ".env"), .extNew, .extOther, .gitBinaryPatch, .patchPayload false, .otherLine, .emptyLine] }
  , -- 8. SS-4: GIT binary patch 削除 (literal 0 -> must pass)
    { raw := "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111111111111111111111111111111111111..0000000000000000000000000000000000000000\nGIT binary patch\nliteral 0\nHcmV?d00001\n\nliteral 11\nScmYe\n"
    , toks := [.diffGit (some "old.bin"), .extDeleted, .extNullNewIndex, .gitBinaryPatch, .patchPayload true, .otherLine, .emptyLine, .patchPayload false, .otherLine] }
  , -- 9. SS-4: 偽装削除 (deleted mode + GIT binary patch だが literal 0 でない -> fail-close)
    { raw := "diff --git a/x.bin b/x.bin\ndeleted file mode 100644\nindex 1111111..0000000\nGIT binary patch\nliteral 12\nTcmc~u\n"
    , toks := [.diffGit (some "x.bin"), .extDeleted, .extNullNewIndex, .gitBinaryPatch, .patchPayload false, .otherLine] }
  , -- 10. SS-4: バイナリ削除の後に注入された hunk (fail-close ERR)
    { raw := "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/old.bin and /dev/null differ\n@@ -0,0 +1 @@\n+secret\n"
    , toks := [.diffGit (some "old.bin"), .extDeleted, .extNullNewIndex, .binaryDiffer none, .hunkHeader 1 0 1, .plusLine "secret"] }
  , -- 11. SS-4: 混合 (text + binary + binary delete)
    { raw := "diff --git a/a.txt b/a.txt\n--- /dev/null\n+++ b/a.txt\n@@ -0,0 +1 @@\n+val1\ndiff --git a/del.bin b/del.bin\ndeleted file mode 100644\nBinary files a/del.bin and /dev/null differ\ndiff --git a/.env b/.env\nnew file mode 100644\nBinary files /dev/null and b/.env differ\ndiff --git a/b.txt b/b.txt\n--- /dev/null\n+++ b/b.txt\n@@ -0,0 +1 @@\n+val2\n"
    , toks := [ .diffGit (some "a.txt"), .minusHeader, .plusHeader (some "a.txt") "++ b/a.txt", .hunkHeader 1 0 1, .plusLine "val1"
              , .diffGit (some "del.bin"), .extDeleted, .binaryDiffer none
              , .diffGit (some ".env"), .extNew, .binaryDiffer (some ".env")
              , .diffGit (some "b.txt"), .minusHeader, .plusHeader (some "b.txt") "++ b/b.txt", .hunkHeader 1 0 1, .plusLine "val2" ] }
  , -- 12. SS-5: 空 hunk 後の +++ /dev/null + secret (path を保って両方検出)
    { raw := "diff --git a/f.txt b/f.txt\n--- /dev/null\n+++ b/f.txt\n@@ -0,0 +1,0 @@\n+++ /dev/null\n+secret\n"
    , toks := [.diffGit (some "f.txt"), .minusHeader, .plusHeader (some "f.txt") "++ b/f.txt", .hunkHeader 1 0 0, .plusHeader none "++ /dev/null", .plusLine "secret"] }
  , -- 13. SS-5: 空 hunk 後の --- /dev/null + +++ b/docs/x + secret (path 切り替え不可)
    { raw := "diff --git a/src/a.txt b/src/a.txt\n--- /dev/null\n+++ b/src/a.txt\n@@ -0,0 +1,0 @@\n--- /dev/null\n+++ b/docs/x\n+secret\n"
    , toks := [.diffGit (some "src/a.txt"), .minusHeader, .plusHeader (some "src/a.txt") "++ b/src/a.txt", .hunkHeader 1 0 0, .minusHeader, .plusHeader (some "docs/x") "++ b/docs/x", .plusLine "secret"] }
  , -- 14. SS-5: ファイル内本文が +++ /dev/null を含む実 git diff (hunk 内)
    { raw := "diff --git a/notes.txt b/notes.txt\n--- /dev/null\n+++ b/notes.txt\n@@ -0,0 +1,2 @@\n++++ /dev/null\n+secret\n"
    , toks := [.diffGit (some "notes.txt"), .minusHeader, .plusHeader (some "notes.txt") "++ b/notes.txt", .hunkHeader 1 0 2, .plusLine "+++ /dev/null", .plusLine "secret"] }
  , -- 15. SS-5: ヘッダ無しで @@ から始まり +++ /dev/null (fail-close ERR)
    { raw := "@@ -0,0 +1,0 @@\n+++ /dev/null\n+secret\n"
    , toks := [.hunkHeader 1 0 0, .plusHeader none "++ /dev/null", .plusLine "secret"] }
  , -- 16. SS-5: diff --git 内の +++ /dev/null は --- 無し・deleted 無しなら ERR
    { raw := "diff --git a/f.txt b/f.txt\n+++ /dev/null\n@@ -0,0 +1 @@\n+secret\n"
    , toks := [.diffGit (some "f.txt"), .plusHeader none "++ /dev/null", .hunkHeader 1 0 1, .plusLine "secret"] }
  , -- 17. SS-4: rename with modified binary
    { raw := "diff --git a/old.bin b/new.bin\nsimilarity index 85%\nrename from old.bin\nrename to new.bin\nindex 1111111..2222222\nBinary files a/old.bin and b/new.bin differ\n"
    , toks := [.diffGit (some "new.bin"), .extOther, .extOther, .extRenameTo "new.bin", .extOther, .binaryDiffer (some "new.bin")] }
  , -- 18. SS-4: GIT binary patch base85 行が @@ で始まっても hunk error にならない
    { raw := "diff --git a/a.bin b/a.bin\nnew file mode 100644\nGIT binary patch\nliteral 10\n@@bad-hunk-looking-base85\n\n"
    , toks := [.diffGit (some "a.bin"), .extNew, .gitBinaryPatch, .patchPayload false, .badHunkHeader, .emptyLine] }
  ]

def main : IO Unit := do
  let out := String.intercalate "\n" (cases.map renderCase) ++ "\n"
  IO.FS.writeFile "secret-scan/lean/vectors.txt" out
  IO.println s!"wrote {cases.length} vectors"
