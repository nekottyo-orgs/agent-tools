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
    , toks := [ .diffGit (some (.named "a.md")), .minusHeader, .plusHeader (some "a.md") "++ b/a.md", .hunkHeader 1 0 1, .plusLine "one"
              , .diffGit (some (.named "b.md")), .minusHeader, .plusHeader (some "b.md") "++ b/b.md", .hunkHeader 1 1 1, .minusLine, .plusLine "new" ] }
  , -- 4. SS-4: バイナリ追加 (.env)
    { raw := "diff --git a/.env b/.env\nnew file mode 100644\nindex 0000000..db12d84\nBinary files /dev/null and b/.env differ\n"
    , toks := [.diffGit (some (.named ".env")), .extNew, .extIndex false, .binaryDiffer (.addRaw (some "b/.env"))] }
  , -- 5. SS-4: バイナリ変更 (.p12)
    { raw := "diff --git a/cert.p12 b/cert.p12\nindex 1111111..2222222 100644\nBinary files a/cert.p12 and b/cert.p12 differ\n"
    , toks := [.diffGit (some (.named "cert.p12")), .extIndex false, .binaryDiffer (.change (some "cert.p12"))] }
  , -- 6. SS-4: バイナリ削除 (must pass)
    { raw := "diff --git a/old.p12 b/old.p12\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/old.p12 and /dev/null differ\n"
    , toks := [.diffGit (some (.named "old.p12")), .extDeleted, .extIndex true, .binaryDiffer (.delete (.named "a/old.p12") false)] }
  , -- 7. SS-4: GIT binary patch 追加
    { raw := "diff --git a/.env b/.env\nnew file mode 100644\nindex 0000000000000000000000000000000000000000..1111111111111111111111111111111111111111\nGIT binary patch\nliteral 12\nTcmc~u&B@7UD9<m-NihNd9l8W>\n\n"
    , toks := [.diffGit (some (.named ".env")), .extNew, .extIndex false, .gitBinaryPatch, .patchHeader false, .patchData, .emptyLine] }
  , -- 8. SS-4: GIT binary patch 削除 (literal 0 -> must pass)
    { raw := "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111111111111111111111111111111111111..0000000000000000000000000000000000000000\nGIT binary patch\nliteral 0\nHcmV?d00001\n\nliteral 11\nScmYe!NX$!5O<_pN%mV-zz61mS\n"
    , toks := [.diffGit (some (.named "old.bin")), .extDeleted, .extIndex true, .gitBinaryPatch, .patchHeader true, .patchData, .emptyLine, .patchHeader false, .patchData] }
  , -- 9. SS-4: 偽装削除 (deleted mode + GIT binary patch だが literal 0 でない -> fail-close)
    { raw := "diff --git a/x.bin b/x.bin\ndeleted file mode 100644\nindex 1111111..0000000\nGIT binary patch\nliteral 12\nTcmc~u&B@7UD9<m-NihNd9l8W>\n"
    , toks := [.diffGit (some (.named "x.bin")), .extDeleted, .extIndex true, .gitBinaryPatch, .patchHeader false, .patchData] }
  , -- 10. SS-4: バイナリ削除の後に注入された hunk (fail-close ERR)
    { raw := "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/old.bin and /dev/null differ\n@@ -0,0 +1 @@\n+secret\n"
    , toks := [.diffGit (some (.named "old.bin")), .extDeleted, .extIndex true, .binaryDiffer (.delete (.named "a/old.bin") false), .hunkHeader 1 0 1, .plusLine "secret"] }
  , -- 11. SS-4: 混合 (text + binary + binary delete)
    { raw := "diff --git a/a.txt b/a.txt\n--- /dev/null\n+++ b/a.txt\n@@ -0,0 +1 @@\n+val1\ndiff --git a/del.bin b/del.bin\ndeleted file mode 100644\nBinary files a/del.bin and /dev/null differ\ndiff --git a/.env b/.env\nnew file mode 100644\nBinary files /dev/null and b/.env differ\ndiff --git a/b.txt b/b.txt\n--- /dev/null\n+++ b/b.txt\n@@ -0,0 +1 @@\n+val2\n"
    , toks := [ .diffGit (some (.named "a.txt")), .minusHeader, .plusHeader (some "a.txt") "++ b/a.txt", .hunkHeader 1 0 1, .plusLine "val1"
              , .diffGit (some (.named "del.bin")), .extDeleted, .binaryDiffer (.delete (.named "a/del.bin") false)
              , .diffGit (some (.named ".env")), .extNew, .binaryDiffer (.addRaw (some "b/.env"))
              , .diffGit (some (.named "b.txt")), .minusHeader, .plusHeader (some "b.txt") "++ b/b.txt", .hunkHeader 1 0 1, .plusLine "val2" ] }
  , -- 12. SS-5: 空 hunk 後の +++ /dev/null + secret (path を保って両方検出)
    { raw := "diff --git a/f.txt b/f.txt\n--- /dev/null\n+++ b/f.txt\n@@ -0,0 +1,0 @@\n+++ /dev/null\n+secret\n"
    , toks := [.diffGit (some (.named "f.txt")), .minusHeader, .plusHeader (some "f.txt") "++ b/f.txt", .hunkHeader 1 0 0, .plusHeader none "++ /dev/null", .plusLine "secret"] }
  , -- 13. SS-5: 空 hunk 後の --- /dev/null + +++ b/docs/x + secret (path 切り替え不可)
    { raw := "diff --git a/src/a.txt b/src/a.txt\n--- /dev/null\n+++ b/src/a.txt\n@@ -0,0 +1,0 @@\n--- /dev/null\n+++ b/docs/x\n+secret\n"
    , toks := [.diffGit (some (.named "src/a.txt")), .minusHeader, .plusHeader (some "src/a.txt") "++ b/src/a.txt", .hunkHeader 1 0 0, .minusHeader, .plusHeader (some "docs/x") "++ b/docs/x", .plusLine "secret"] }
  , -- 14. SS-5: ファイル内本文が +++ /dev/null を含む実 git diff (hunk 内)
    { raw := "diff --git a/notes.txt b/notes.txt\n--- /dev/null\n+++ b/notes.txt\n@@ -0,0 +1,2 @@\n++++ /dev/null\n+secret\n"
    , toks := [.diffGit (some (.named "notes.txt")), .minusHeader, .plusHeader (some "notes.txt") "++ b/notes.txt", .hunkHeader 1 0 2, .plusLine "+++ /dev/null", .plusLine "secret"] }
  , -- 15. SS-5: ヘッダ無しで @@ から始まり +++ /dev/null (fail-close ERR)
    { raw := "@@ -0,0 +1,0 @@\n+++ /dev/null\n+secret\n"
    , toks := [.hunkHeader 1 0 0, .plusHeader none "++ /dev/null", .plusLine "secret"] }
  , -- 16. SS-5: diff --git 内の +++ /dev/null は --- 無し・deleted 無しなら ERR
    { raw := "diff --git a/f.txt b/f.txt\n+++ /dev/null\n@@ -0,0 +1 @@\n+secret\n"
    , toks := [.diffGit (some (.named "f.txt")), .plusHeader none "++ /dev/null", .hunkHeader 1 0 1, .plusLine "secret"] }
  , -- 17. SS-4: rename with modified binary
    { raw := "diff --git a/old.bin b/new.bin\nsimilarity index 85%\nrename from old.bin\nrename to new.bin\nindex 1111111..2222222\nBinary files a/old.bin and b/new.bin differ\n"
    , toks := [.diffGit (some (.named "new.bin")), .extOther, .extOther, .extRenameTo (.named "new.bin"), .extIndex false, .binaryDiffer (.change (some "new.bin"))] }
  , -- 18. SS-4: GIT binary patch delta 変更
    { raw := "diff --git a/a.bin b/a.bin\nindex 1111111..2222222\nGIT binary patch\ndelta 10\nRcmX@fc!qJpN#=;iC;%711OEU3\n\n"
    , toks := [.diffGit (some (.named "a.bin")), .extIndex false, .gitBinaryPatch, .patchHeader false, .patchData, .emptyLine] }
  , -- 19. SS-4: GIT binary patch 削除 (literal 0) 後に hunk 注入 -> ERR
    { raw := "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111..0000000\nGIT binary patch\nliteral 0\nHcmV?d00001\n\n@@ -0,0 +1 @@\n+secret\n"
    , toks := [.diffGit (some (.named "old.bin")), .extDeleted, .extIndex true, .gitBinaryPatch, .patchHeader true, .patchData, .emptyLine, .hunkHeader 1 0 1, .plusLine "secret"] }
  , -- 20. SS-4: GIT binary patch 削除 (literal 0) 後に Binary files 注入 -> ERR
    { raw := "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111..0000000\nGIT binary patch\nliteral 0\nHcmV?d00001\n\nBinary files /dev/null and b/.env differ\n"
    , toks := [.diffGit (some (.named "old.bin")), .extDeleted, .extIndex true, .gitBinaryPatch, .patchHeader true, .patchData, .emptyLine, .binaryDiffer (.addRaw (some "b/.env"))] }
  , -- 21. SS-4: GIT binary patch 内の不正な @@ 行 -> ERR
    { raw := "diff --git a/a.bin b/a.bin\nnew file mode 100644\nGIT binary patch\nliteral 10\n@@bad-hunk-looking-base85\n\n"
    , toks := [.diffGit (some (.named "a.bin")), .extNew, .gitBinaryPatch, .patchHeader false, .badHunkHeader, .emptyLine] }
  , -- 22. SS-4: 末尾 ` and /dev/null` のバイナリ変更 -> finding
    { raw := "diff --git a/x and /dev/null b/x and /dev/null\nindex 1111111..2222222\nBinary files a/x and /dev/null and b/x and /dev/null differ\n"
    , toks := [.diffGit (some (.named "x and /dev/null")), .extIndex false, .binaryDiffer (.change (some "x and /dev/null"))] }
  , -- 23. SS-4: 末尾 ` and /dev/null` への rename+変更 -> finding
    { raw := "diff --git a/old.bin b/y and /dev/null\nsimilarity index 53%\nrename from old.bin\nrename to y and /dev/null\nindex 1111111..2222222\nBinary files a/old.bin and b/y and /dev/null differ\n"
    , toks := [.diffGit none, .extOther, .extOther, .extRenameTo (.named "y and /dev/null"), .extIndex false, .binaryDiffer (.delete (.named "a/old.bin and b/y") true)] }
  , -- 24. SS-5: Start の裸の + 行の後に @@ -> ERR
    { raw := "+junk\n@@ -0,0 +1 @@\n+secret\n"
    , toks := [.plusLine "junk", .hunkHeader 1 0 1, .plusLine "secret"] }
  , -- 25. SS-4: UnifiedHeader -> Binary files -> finding
    { raw := "--- /dev/null\nBinary files /dev/null and b/.env differ\n"
    , toks := [.minusHeader, .binaryDiffer (.addRaw (some "b/.env"))] }
  , -- 26. SS-5: UnifiedHeader で +++ 無しの @@ -> ERR
    { raw := "--- /dev/null\n@@ -0,0 +1 @@\n+secret\n"
    , toks := [.minusHeader, .hunkHeader 1 0 1, .plusLine "secret"] }
  , -- 27. SS-4: new file mode + rename to の矛盾 -> ERR
    { raw := "diff --git a/.env b/.env\nnew file mode 100644\nrename to assets/fake.png\nBinary files /dev/null and b/.env differ\n"
    , toks := [.diffGit (some (.named ".env")), .extNew, .extRenameTo (.named "assets/fake.png"), .binaryDiffer (.addRaw (some "b/.env"))] }
  , -- 28. SS-5: new file mode + +++ /dev/null -> ERR
    { raw := "diff --git a/f.txt b/f.txt\nnew file mode 100644\n--- /dev/null\n+++ /dev/null\n@@ -0,0 +1 @@\n+secret\n"
    , toks := [.diffGit (some (.named "f.txt")), .extNew, .minusHeader, .plusHeader none "++ /dev/null", .hunkHeader 1 0 1, .plusLine "secret"] }
  , -- 29. SS-4: deleted + null index + GIT binary patch + EOF (flush_pending) -> finding
    { raw := "diff --git a/x.bin b/x.bin\ndeleted file mode 100644\nindex 1111111..0000000\nGIT binary patch\n"
    , toks := [.diffGit (some (.named "x.bin")), .extDeleted, .extIndex true, .gitBinaryPatch] }
  , -- 30. SS-4: deleted + 非ゼロ index + GIT binary patch + literal 0 -> finding
    { raw := "diff --git a/x.bin b/x.bin\ndeleted file mode 100644\nindex 1111111..2222222\nGIT binary patch\nliteral 0\nHcmV?d00001\n"
    , toks := [.diffGit (some (.named "x.bin")), .extDeleted, .extIndex false, .gitBinaryPatch, .patchHeader true, .patchData] }
  , -- 31. SS-4: new file mode + Binary files a/x and /dev/null differ -> finding
    { raw := "diff --git a/.env b/.env\nnew file mode 100644\nBinary files a/.env and /dev/null differ\n"
    , toks := [.diffGit (some (.named ".env")), .extNew, .binaryDiffer (.delete (.named "a/.env") false)] }
  , -- 32. SS-4: rename to と b_path 不一致 -> unknown (file = none)
    { raw := "diff --git a/.env b/.env\nrename to assets/fake.png\nBinary files a/.env and b/.env differ\n"
    , toks := [.diffGit (some (.named ".env")), .extRenameTo (.named "assets/fake.png"), .binaryDiffer (.change (some ".env"))] }
  , -- 33. SS-4: Body -> Binary files -> finding
    { raw := "+++ b/f.txt\n@@ -0,0 +1 @@\n+ok\nBinary files /dev/null and b/.env differ\n"
    , toks := [.plusHeader (some "f.txt") "++ b/f.txt", .hunkHeader 1 0 1, .plusLine "ok", .binaryDiffer (.addRaw (some "b/.env"))] }
  , -- 34. SS-5: UnifiedHeader で裸の + 行 -> ERR
    { raw := "--- /dev/null\n+secret\n"
    , toks := [.minusHeader, .plusLine "secret"] }
  , -- 35. 件1: 短い null index (core.abbrev=4) のバイナリ削除 -> must pass
    { raw := "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 7b26..0000\nBinary files a/old.bin and /dev/null differ\n"
    , toks := [.diffGit (some (.named "old.bin")), .extDeleted, .extIndex true, .binaryDiffer (.delete (.named "a/old.bin") false)] }
  , -- 36. 件2: diff.noprefix=true 時の b/ ディレクトリ配下追加 -> file = b/add.bin
    { raw := "diff --git b/add.bin b/add.bin\nnew file mode 100644\nindex 0000000..db12d84\nBinary files /dev/null and b/add.bin differ\n"
    , toks := [.diffGit (some (.named "b/add.bin")), .extNew, .extIndex false, .binaryDiffer (.addRaw (some "b/add.bin"))] }
  , -- 37. 件3: 旧 path に ` and b/` を含むバイナリ削除 -> must pass
    { raw := "diff --git a/old and b/icon.bin b/old and b/icon.bin\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/old and b/icon.bin and /dev/null differ\n"
    , toks := [.diffGit (some (.named "old and b/icon.bin")), .extDeleted, .extIndex true, .binaryDiffer (.delete (.named "a/old and b/icon.bin") true)] }
  , -- 38. 件3 対照: diff --git と矛盾する ` and b/` 付き削除行 -> finding (file = none / <unknown>)
    { raw := "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/old.bin and b/evil.bin and /dev/null differ\n"
    , toks := [.diffGit (some (.named "old.bin")), .extDeleted, .extIndex true, .binaryDiffer (.delete (.named "a/old.bin and b/evil.bin") true)] }
  , -- 39. 件5: literal 0 の直後に EOF が来る truncated patch -> ERR
    { raw := "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111..0000000\nGIT binary patch\nliteral 0\n"
    , toks := [.diffGit (some (.named "old.bin")), .extDeleted, .extIndex true, .gitBinaryPatch, .patchHeader true] }
  , -- 40. 件5: literal 0 の直後に diff --git が来る truncated patch -> ERR
    { raw := "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111..0000000\nGIT binary patch\nliteral 0\ndiff --git a/ok.txt b/ok.txt\n--- /dev/null\n+++ b/ok.txt\n@@ -0,0 +1 @@\n+hello\n"
    , toks := [ .diffGit (some (.named "old.bin")), .extDeleted, .extIndex true, .gitBinaryPatch, .patchHeader true
              , .diffGit (some (.named "ok.txt")), .minusHeader, .plusHeader (some "ok.txt") "++ b/ok.txt", .hunkHeader 1 0 1, .plusLine "hello" ] }
  , -- 41. 件6: diff.submodule=log の Submodule サマリがバイナリ通知の直後・次ファイル前に出る -> OK
    { raw := "diff --git a/a.bin b/a.bin\nnew file mode 100644\nindex 0000000..db12d84\nBinary files /dev/null and b/a.bin differ\nSubmodule submod 5a86f07..8d454d4:\n  > update sub\ndiff --git a/ok.txt b/ok.txt\n--- /dev/null\n+++ b/ok.txt\n@@ -0,0 +1 @@\n+hello\n"
    , toks := [ .diffGit (some (.named "a.bin")), .extNew, .extIndex false, .binaryDiffer (.addRaw (some "b/a.bin"))
              , .submoduleHeader, .submoduleBody
              , .diffGit (some (.named "ok.txt")), .minusHeader, .plusHeader (some "ok.txt") "++ b/ok.txt", .hunkHeader 1 0 1, .plusLine "hello" ] }
  , -- 42. 件6 対照: Submodule サマリ中に + 行を注入 -> ERR
    { raw := "diff --git a/old.bin b/old.bin\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/old.bin and /dev/null differ\nSubmodule submod 5a86f07..8d454d4:\n+secret\n"
    , toks := [.diffGit (some (.named "old.bin")), .extDeleted, .extIndex true, .binaryDiffer (.delete (.named "a/old.bin") false), .submoduleHeader, .plusLine "secret"] }
  , -- 43. 件7: 重複 index 行で null の後に非 null -> ERR
    { raw := "diff --git a/x.bin b/x.bin\ndeleted file mode 100644\nindex 1111111..0000000\nindex 1111111..2222222\nGIT binary patch\nliteral 0\nHcmV?d00001\n"
    , toks := [.diffGit (some (.named "x.bin")), .extDeleted, .extIndex true, .extIndex false, .gitBinaryPatch, .patchHeader true, .patchData] }
  , -- 44. 件7: 重複 index 行で非 null の後に null -> ERR
    { raw := "diff --git a/x.bin b/x.bin\ndeleted file mode 100644\nindex 1111111..2222222\nindex 1111111..0000000\nBinary files a/x.bin and /dev/null differ\n"
    , toks := [.diffGit (some (.named "x.bin")), .extDeleted, .extIndex false, .extIndex true, .binaryDiffer (.delete (.named "a/x.bin") false)] }
  , -- 45. must1 (R2): deleted mode 無しの曖昧 `and b/... and /dev/null` -> finding (file = none / <unknown>)
    { raw := "diff --git a/assets/old.png b/assets/old.png\nBinary files a/assets/old.png and b/evil.bin and /dev/null differ\n"
    , toks := [.diffGit (some (.named "assets/old.png")), .binaryDiffer (.delete (.named "a/assets/old.png and b/evil.bin") true)] }
  , -- 46. must1 (R9): 非曖昧な old / b_path 不一致の削除行 -> finding (file = none / <unknown>)
    { raw := "diff --git a/assets/old.png b/assets/old.png\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/evil.bin and /dev/null differ\n"
    , toks := [.diffGit (some (.named "assets/old.png")), .extDeleted, .extIndex true, .binaryDiffer (.delete (.named "a/evil.bin") false)] }
  , -- 47. must2 (R4): 非 UTF-8 diff --git + Binary files /dev/null and b/assets/logo.png -> finding (file = none / <unknown>)
    { raw := "diff --git \"a/evil\\377.bin\" \"b/evil\\377.bin\"\nnew file mode 100644\nBinary files /dev/null and b/assets/logo.png differ\n"
    , toks := [.diffGit (some .opaque), .extNew, .binaryDiffer (.addRaw (some "b/assets/logo.png"))] }
  , -- 48. must2 (R5): 非 UTF-8 diff --git + Binary files change -> finding (file = none / <unknown>)
    { raw := "diff --git \"a/evil\\377.bin\" \"b/evil\\377.bin\"\nBinary files a/assets/logo.png and b/assets/logo.png differ\n"
    , toks := [.diffGit (some .opaque), .binaryDiffer (.change (some "assets/logo.png"))] }
  , -- 49. must2 (R6): 非 UTF-8 diff --git + rename to + GIT binary patch -> finding (file = none / <unknown>)
    { raw := "diff --git \"a/evil\\377.bin\" \"b/evil\\377.bin\"\nrename to assets/logo.png\nGIT binary patch\nliteral 4\nLcmZQzU|;|M00aO5\n"
    , toks := [.diffGit (some .opaque), .extRenameTo (.named "assets/logo.png"), .gitBinaryPatch, .patchHeader false, .patchData] }
  , -- 50. must2 (R7): 片側非 UTF-8 diff --git (b 側のみ) + rename to + GIT binary patch -> finding (file = none / <unknown>)
    { raw := "diff --git a/evil.bin \"b/evil\\377.bin\"\nrename to assets/logo.png\nGIT binary patch\nliteral 4\nLcmZQzU|;|M00aO5\n"
    , toks := [.diffGit (some .opaque), .extRenameTo (.named "assets/logo.png"), .gitBinaryPatch, .patchHeader false, .patchData] }
  , -- 51. should1 (R8): UTF-8 b_path + 非 UTF-8 old の削除行不一致 -> finding (file = none / <unknown>)
    { raw := "diff --git a/real.bin b/real.bin\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files \"a/other\\377.bin\" and /dev/null differ\n"
    , toks := [.diffGit (some (.named "real.bin")), .extDeleted, .extIndex true, .binaryDiffer (.delete .opaque false)] }
  , -- 52. should1 対称: 非 UTF-8 b_path + UTF-8 old の削除行不一致 -> finding (file = none / <unknown>)
    { raw := "diff --git \"a/evil\\377.bin\" \"b/evil\\377.bin\"\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/real.bin and /dev/null differ\n"
    , toks := [.diffGit (some .opaque), .extDeleted, .extIndex true, .binaryDiffer (.delete (.named "a/real.bin") false)] }
  , -- 53. 後方互換: 両側非 UTF-8 の正当バイナリ削除 -> must pass
    { raw := "diff --git \"a/old\\377.bin\" \"b/old\\377.bin\"\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files \"a/old\\377.bin\" and /dev/null differ\n"
    , toks := [.diffGit (some .opaque), .extDeleted, .extIndex true, .binaryDiffer (.delete .opaque false)] }
  ]

def main : IO Unit := do
  let out := String.intercalate "\n" (cases.map renderCase) ++ "\n"
  IO.FS.writeFile "secret-scan/lean/vectors.txt" out
  IO.println s!"wrote {cases.length} vectors"
