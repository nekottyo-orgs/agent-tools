# 0001: Bash の PreToolUse gate を 1 つの dispatcher で束ねる

- 状態: 採用
- 日付: 2026-11-15

## 背景

この ADR は、dispatcher を入れた commit c1cdcb0 より後に、code と commit 履歴から起こした後追いの記録である。c1cdcb0 は PR を通らずに main へ直接入っている。この repo に入る前の経緯は記録なし。

Bash の PreToolUse hook として動く gate が複数ある。`src/main.rs` の冒頭のコメントには、次の事実がある。

- 律速は bash と jq の起動。gate を別々に登録すると、1 回に約 60 ms 待つ
- きっかけ語の無いコマンドは、実測で 52%

約 60 ms と 52% の測り方 (対象の期間、件数) は記録なし。

## 決定

Bash の PreToolUse gate 群を 1 つのプロセス `bash-gates` で受ける。command に各 gate のきっかけ語があるものだけを並列に起動し、子の結果を 1 つにまとめて返す。

### 起動する gate を選ぶ

- きっかけ語は、manifest の `dispatched` から実行時に読む。対象は、dispatcher 経由と指定された子だけ。gate を足したときに code を直し忘れる経路を作らないため。読む費用は起動の費用に比べて小さい
- 子ごとのきっかけ語は 2 種類。`words` はコマンド語として現れたときに当たる (前後が `[A-Za-z0-9_.-]` 以外か、行頭・行末)。`substrings` は部分文字列として含まれれば当たる
- 照合は、生の command、そこから `\` `"` `'` を消した command (改行は保持)、および行継続 (`\` + CR? + LF) と `\` `"` `'` を消した command に掛ける。いずれかに当たれば起動する。gate ごとに quote や行継続の外し方が違うので、1 つだけでは子の照合の上位集合にならない
- コマンド位置が静的に透明 (transparent) な command で 1 本も当たらなければ、子を起動せずに stdout を空で返す。例外として、コマンド位置が不透明 (opaque: コマンド位置に静的断定できない展開 (`$var`・`$(...)`・`~/bin/x` を含む)・コマンド語内の行継続 (リダイレクト対象語内の行継続は、コマンドにならないので透明)・グロブ・不透明コマンド (`eval`・`exec`・`source`・`.`・`trap`・`alias`・`let`・`mapfile`・`readarray`・`coproc`・`sh` / `bash` 等のシェル。`bash x.sh` と `sh -c` を含む)・未閉 quote のほか、引数位置でも内部を追えない構文 (バッククォート・算術内の識別子 (`$((x+1))`・`((x+1))`)・旧式算術展開 (`$[x]`)・`[[ $a -eq 1 ]]` の算術比較・間接展開 `${!...}` (`${!}`・`${!:...}`・`${!-...}`・`${!=...}`・`${!+...}`・`${!#}`・`${!?}`・`${!#:...}`・`${!?:...}`・`${!arr[@]}` / `${!arr[*]}` の配列キー列挙 (添字の `[@]` / `[*]` 判定を添字範囲内に限定) を除く)・ダブルクォート内 `${...}` の `'` / `$'` 引用 (パターン演算子 `%` `%%` `#` `##` `/` `^` `,` の後続ではパターン引用として追跡し、それ以外の演算子や演算子前では fail-closed で opaque にする)・`declare` / `typeset` / `local` の `-n` (nameref)、`-i` / `-I` / `+I` (整数属性または属性継承で純粋な整数リテラル `[+-]?[0-9]+` の代入以外、すなわち単独宣言 `declare -i x`・識別子/展開/配列代入を含む宣言・配列要素代入)、クォート付きまたは非数字添字付きの宣言名 (`declare 'a[x]'=1`・`declare 'a[$(...)]'=1`・`declare a[x]=1`、および非代入の `declare 'a[0]'`)、およびそのオプション位置 (`--` や最初の非オプション語・配列代入より前、かつ代入右辺以外) に現れる展開・`$'...'`・`$"`・`~`・ブレース展開・グロブ・`printf -v` (連続する複数 `-v`、オプション位置の `-` 単独語に展開断片が続く形・展開・グロブ・複数ブラケットグロブ・`$'-va[...]'`、および単一 RHS / 副コマンド内や `+=` / 添字要素代入 (添字の数値順と記述順の逆転・複数要素間の中間挿入・連想配列のハッシュ順を吸収するため、添字代入・複合配列代入および添字/複数要素/追加配列への再代入では 3 要素 `-` / `v` / `[` の全部分列閉包 (`dash_bracket` を含む結合的・可換・単調な両方向結合) で追跡) / `${...[*]}`・`${*}`・`$*` 結合時の `IFS` 先頭バイト (`IFS` 未設定または安全な既定値 `' '`・`IFS=''`・既知の安全先頭バイトでは発火せず、`IFS=...` / `+=` / `${IFS:=...}` (unquoted チルダ `${IFS:=~}` / `${IFS=~}` や `ParamSub`・`ArrayAssign`・`Cond` 内のネスト代入を含む) / `read IFS` / `printf -v IFS` (展開・ブレース展開由来の `-v` / `-vIFS` を含む) / `wait -p IFS` (`-pIFS` 等、job なし時に空になる経路) / 宣言 builtin (`export`・`readonly`・`declare`・`typeset`・`local`) のブレース展開 (一般変数および `HOME` / `OLDPWD` / `PWD` の代入展開、分岐内の quote/escape 付き `{`・`}`・`,` を保持した展開、不均衡ブレースの fail-closed 判定、および `export opt=-{t..w..2}a[0]` 等の割当 RHS のブレース展開を含む) / `for`・`select` 束縛 / 同一コマンド内 `declare -l` / `$'\0'` の NUL によるトークン終端後続バイト等で先頭バイトが `-`・`v`・`[` のいずれかになりうる場合と動的展開・代入で先頭バイト不明な場合は `{dash, v, bracket}` で fail-closed に結合。`${...[@]}` は IFS 結合しないため対象外) / `set` による位置パラメータ (`$1..$9`・`${10..}` (先行ゼロ付き `${01}`・`${001}`・`${010}` 等を含む)・`$*`・`${*}`・`$@`・`${@}`。クォート / エスケープされた `--`・`-`・`-e`・`-o` / `+o` 等の区切り・フラグ語および `-oo` / `+oo` / `-oeo` / `-ooo` 等の複数 `o` 結合フラグによる複数 option 名消費も追跡し、区切り前の展開・グロブ・ブレース展開および位置パラメータ列中の語数変化しうる展開 (非クォート展開・`"$@"`・`"${arr[@]}"`・`"${!arr[@]}"`・グロブ・ブレース展開) は fail-closed で opaque にする) / `for`・`select` のループ変数束縛 (`time` / `time -p` / `time --` / `time !` / `! time` 接頭辞付き、`;` / 改行 / `{` + 任意 metacharacter (`>`・`<`・`(` 等) 跨ぎの暗黙 `"$@"` ループ、および改行・コメント跨ぎの `in` リスト (`for IFS` における `[...]` ブラケットグロブの動的 IFS 扱い、および非 `IFS` ループ変数・複合配列要素における `*` / `?` / `[...]` / `,`・`..` を含むブレース展開の `DashVSub` 合成を含む; `for f in *.txt; do echo "$f"; done` や `for f in *.txt; do printf '%s\n' "$f"; done` 等の無害な glob ループは `printf` 危険引数位置へ渡らないため透明維持) を含む) / 非クォートの `~` / `~-` / `~+` による追跡済み `HOME` / `OLDPWD` / `PWD` の `DashVSub` 合成 (語頭・割当右辺 `=`/`:` 直後・非割当引数語の `<ident>=~` / `<ident>=b:~`・非割当を含む `:` チルダ終端 (`~:a` / `~-:a` / `~+:a`)・`for` / `select` / `ArrayAssign` (`[0]=${x:-~:a}` を含む) / `printf` オプション位置および `CmdSub` (`$(...)`・内部の `case ... esac` および step 付き連番を含む静的ブレース展開 `-{t..w..2}a[0]` を含む) 内におけるブレース展開経由 `{~,x}` / `~{,}` / `~{x,}` / `~{,}{-,x}` / `~{,}{+,x}` / `~{x,}-` / `~{x,}+` / `~{a,}{b,}-` / `~{x,}-/a` 等および分岐内 quote/escape 付き `~{'x}',}` / `~{' ',}` / `~{\},}` 等・非クォート `${...}` 演算子直後・割当 RHS 内の colon 区切り `${var:-:~}` / `${var:-~:a}` 等 (`${var:-:~}` は非割当文脈および quoted では literal を維持し、`${var:-~:a}` は bash 5.2 の非クォートでは `$HOME:a` に展開されるが `echo` 文脈は `printf` オプション sink でないため透明維持) および `"..."` 内を含む `${var/pat/~}` / `${var//pat/~}` / `${var////~}` / `${var///pat/~}` 置換文字列先頭位置の非引用チルダ、ならびに `printf -v` (`-vHOME` や展開フラグ経由を含む)・`read` (`-a` の分離済み変数名検査 `ReadArrVar` による `read -a "$v"` および `-a[...]` 等の attached bracket 検査を含む。`read -p "$prompt"` は維持)・`${VAR:=...}` / `${VAR=...}` (配列要素 `${opt[0]:=-va[0]}` を含む一般変数・チルダ環境変数の追跡; 一般変数では `sub_dv` のみを合成して無害な `$x` で `DashVSub::ALL` を立てず、チルダ環境変数の値不明時のみ `DashVSub::ALL` として fail-closed 追跡)・宣言 builtin のブレース展開経由の単調更新; 未代入時は動的展開扱いのみ維持) / `<ident>=` の割当認識を実際の割当文脈 (コマンド位置・`declare`/`typeset`/`local`・`export`/`readonly`) に限定し `set`・`for`・`select` 等の非割当文脈では `=` 前後のバイト保持およびグロブ・ブラケット検査を維持しつつ `<ident>=~` / `<ident>=b:~` のチルダ展開は追跡 / 同一コマンド内の `declare -l` 小文字化属性 / 複数断片 / 配列代入 (`+=` を含む) / クォート付きを含む `export`・`readonly`・`declare`・`typeset`・`local` 代入 / `case` 文内 (`;;`・`;&`・`;;&` 後を含む) の先行代入から `-`・`v`・`[` の部分列を組立しうる展開を含む) / `read` / `unset` / `wait -p` の変数名引数、リダイレクトの添字付き fd 変数 (`{a[x]}>/dev/null`)、複合配列代入の添字 (`a=([x]=1)` 等、非クォートの純粋数字添字 `[0]=1` 以外)、`[[ -v ]]` / `test -v` / `[ -v ]` の対象名に添字 `[`・展開・グロブ・ブレース展開を含むもの) を含む。また、非クォートおよびダブルクォート内の複数バイトトークン照合では行継続 (`\` + CR? + LF) を畳んで解釈する) な command では、fail-closed として trigger が当たらなくても対象となる全ての子 (eligible child) を選択して起動する
- 設計境界 (既知のモデル外): `substrings` のみの gate は静的文字種別の有無のみで判定し、コマンド位置が透明なときの引数位置での変数展開・文字列組立は追跡しない。また `find` 引数内 (リダイレクト対象語を除く) では非クォートの `$` 系展開 (`$var`・`${...}`・`$(...)`・`$((...))`・`$'-exec'`・`$"..."`)・ダブルクォート内コマンド置換 `$(...)`・単独およびディレクトリスタックの非クォートチルダ展開 (`~`・`~-`・`~+`・`~+N`・`~-N`)・および `,` または `..` (連番展開) と非クォートの `{` を含みかつ `-` で始まる / `{-` または `,-` を含む / 空分岐を伴う `}-` (`{,`・`,}`・`,,` のいずれかと `}-`) を含む / チルダと結合する (`{~`・`,~`・`}~`・`~{`) 語の非クォートブレース展開 (`-{true,exec}`・`-{e..e}xec`・`{-print,-exec}`・`{a,-exec}`・`{x,}-exec`・`{,}-exec`・`{a,~}`・`~{a,}`・`{a,}~` 等) を fail-closed にする。静的な `-exec` / `-execdir` / `-ok` / `-okdir` (クォートや行継続で分割された形を含む) は fail-closed にせず、次の語をコマンド位置として分類する。その語がきっかけ語なら該当する子、不透明 (`bash x.sh`・`$var`・`g$()h` 等) なら全員を起動し、透明できっかけ語も無ければ起動しない (`find . -exec echo ok \;`)。他方、`find "$DIR" -type f`・`find . -name "$PAT"`・`find "${DIR:-.}" -type f`・`find ~/dir -type f`・`find ~+0/dir -type f`・`find ~user -type f`・`find src/{a,b} -type f`・`find src/{a,b}-test -type f`・`find ~/{a,b} -type f`・`find . -maxdepth 0 -exec echo --file={} \;` 等の日常コマンドの過剰発火を避けるため、ダブルクォート内の `$var` / `${...}` / `$((...))` (その内部の展開を含む)・パスやユーザー名を伴うチルダ展開 (`~/...`・`~+N/...`・`~-N/...`・`~user`)・`,` も `..` も含まない `{}` プレースホルダ・`find src/{1..3} -type f`・および上記条件に当てはまらないブレース展開は透明扱いとする
- wrapper の引数と算術の `((` で opaque にする形 (fail-closed):
  - xargs の置換文字列 (`-I R`・`-IR`・`-J R`・`--replace[=R]`) を含む語がコマンド位置 (wrapper の連鎖や `find -exec` の直後) に来る形 (`xargs -I CMD env CMD -c ...`) は opaque (入力次第でコマンド名・オプションが入れ替わる)。置換文字列を引数位置に使うだけの `xargs -I % echo %`・`xargs -I {} echo {}` は透明。`find` 引数内では、最初のパス語を消費した後、および `-` で始まる語・`!`・`(`・`)` のいずれかで式が始まった後 (2 番目以降のパス語および認識できない主キー / オプションの直後を含む) に置換文字列を含む語が来ると fail-closed で opaque にする (`xargs -I X find . -maxdepth 0 X sh -c ... \;` 等、https://github.com/nekottyo-orgs/agents/issues/1358 で修正)。日常の `xargs -I {} find {} -name x` や `find . -name {}` を過剰起動にしないため、追跡しない (透明のまま残す) 範囲は「`find` の最初のパス語」と「値を取る既知の `find` 主キー / オプション (`-name`・`-maxdepth` 等 1 引数、`-fprintf` 2 引数) の値位置」のみに狭めた (値位置でも非クォートのチルダ展開や危険なブレース展開を含む場合は従来どおり opaque)
  - xargs の置換文字列は 1 本しか記録しないので、記録がある状態で 2 本目の置換指定 (`-I`・`-J`・`-IY`・`--replace[=Y]`) が来る形 (`xargs -I X xargs -I Y X -c ...`。`-a` や `env` を挟む形、同じ文字列の再指定も含む) は opaque にする。上書きすると外側の X の記録が消え、X がコマンド位置に来ても見逃すため。置換指定を伴わない内側の xargs (`xargs -I X xargs -n 1 X ...`) は記録が残るので従来どおり
  - 代入形の語 (`xargs -I R env R=x echo`・`sudo R=x`) は、置換文字列が `=` の位置までに始まるときだけ opaque にする (`-I A=B env A=B` のように `=` をまたぐ置換文字列も含む)。名前側が入力次第で別の語になるため。値側だけに置換文字列がある `FOO=R` は語の構造を変えないので透明のまま
  - wrapper のオプション引数 (`env -u X`・`sudo -u U`・`xargs -n N` 等で値として読み捨てる語) が展開で argv の数を変えうる形は opaque (`env -u {FOO,sh,-c} ...` は `-u FOO sh -c`)。引用符の内外は区別せず、`*`・`?`・`[`、または `{` と `,` / `..` を含む語、および `env -u A=$(...)` のような代入に見える語内の展開が対象。`{}` 単体と通常の引数 (`env -u FOO echo hi`) は透明
  - 算術の `((` が語に直結する形 (`if((x))`・`while((x))`・`time((x))`・`for((x;0;0))`) と、`for` の後ろ (cmd_pos が落ちる) に来る `for ((x;0;0))` は opaque にする (`x='a[$(...)]'` の算術評価でコマンド置換が走る)。空白を挟んだ `if ((1))`・`time ((1))`・`f() ((1))` は従来どおり算術として追う (識別子を含めば opaque)
  - wrapper の後ろの `=` を含む語は、クォートや `\=` 付きでも env / sudo が代入として読むので、シェルの代入と同様に読み捨ててコマンド位置を次の語へ続ける (`env 'FOO=bar' sh -c ...`・`sudo 'A=b' sh -c ...`・`env 1=2 sh`)。コマンド語より後ろの `=` (`env echo a=b`) は引数なので透明
- 設計境界 (追跡しない範囲):
  - コマンド位置の wrapper として読むのは `command`・`builtin`・`nohup`・`setsid`・`time`・`env`・`nice`・`stdbuf`・`sudo`・`doas`・`timeout`・`xargs` だけ。未列挙の wrapper (`ionice`・`chroot`・`watch`・`ssh` 等)・インタプリタ (`python3 -c`・`perl -e` 等)・それらの `-c` 文字列の引数位置は追跡せず、透明扱いになる。`sh -c` / `bash -c` はシェル自体が不透明コマンドなので全員起動になる
  - 算術評価は `$((...))`・`$[...]`・`((...))`・`[[ -eq ]]`・`declare -i` / `-I` / `+I` (整数リテラル初期化以外の宣言)・`[[ -v ]]` / `test -v` / `[ -v ]`・`printf -v`・`read`・`unset`・`wait -p`・リダイレクト fd 変数添字 `{a[x]}>`・複合配列代入の添字等の入口を opaque にする。変数名を取る他の builtin の棚卸しとして、`read -a` の配列名と `getopts` の変数名は添字が算術評価されないことを実 bash で確認済みで、透明扱いとする。また `declare -i x=0; x='a[$(...)]'` のように純粋な整数リテラルで初期化した `-i` 変数を別の後続文で再代入・`read`・`printf -v` 書き換えする経路は、ステートメントを跨ぐ変数属性テーブルを持たないため (nameref `-n` も宣言時点で fail-closed にしており属性追跡は持たない) 追跡せず透明扱いになる (単独宣言 `declare -i x` / `declare -I x` / `declare +I x` は宣言時点で opaque)。同様に、ステートメントを跨ぐ小文字属性 (`declare -l IFS; IFS='V'`・`declare -l opt; opt='-Va[0]'`)、パラメータ展開での大文字小文字変換 (`${var,,}`・`${var,}`・`${var~~}`・`${var~}`、例: `opt='-Va[0]'; printf "${opt,,}"` — `DashVSub` が Lean で可換性・結合性を証明した `{'-', 'v', '['}` の 7 状態部分列閉包のみを持ち、大文字 `'V'` を一律に `'v'` へ畳むと無害な `IFS='V'` や `-V...` で過検出するため)、および `shift` や関数呼び出し引数 (`f() { ...; }; f '-' 'a[0]'`) による位置パラメータの組み替え、および `~user`・ディレクトリスタック (`~+N` / `~-N`) のチルダ展開値解決 (OS の passwd DB / `DIRSTACK` 参照を要しコマンド位置と `find` 引数外では静的追跡不能なため動的展開扱いのみ維持)、ならびに静的解析では原理的に追えない実行時合成・任意変数 dataflow 経路 ((1) runtime decode された command substitution (`printf '\x2dva\x5b0\x5d'` 等) で `-` や `[` を隠す `PrintfOpt` 形、(2) `getopts` の文字単位捕捉による `HOME` / `OLDPWD` / `PWD`・`OPTARG` 合成、(3) `read` / `printf -v` による任意 (非チルダ環境変数・非 `IFS`) 変数への書込み、および `$(...)` 内の一般の非チルダ グロブ出力フィルタや 64 分岐超の巨大ブレース範囲からの実行時 stdout 合成) は追跡せず透明扱いになる
  - 監査 round 2 の残件 (2026-12-17、PR #143 の round-15 上限で merge し、監査 round 3 として agents #1641 に列挙して追跡する範囲。いずれも runtime の Rust binary では下記のとおりで、New Must 2-6 は main にも存在した fail-open であり PR #143 による後退ではない):
    - Rust / Lean parity の回帰 (round 15 で混入): `splitBraceBranches` / `parseRangeStep` の単独数字範囲 (`{1..5}` 等) と先行ゼロ付き step (`{t..w..02}`、`{1..10..01}` 等) で Rust と Lean が 15 件乖離する。Rust binary 側が正しく fail-closed / ALLOW を判定しており、Lean モデル側の追随が round 3 の最優先項目
    - 外側ブレースの接尾辞 (`{a,~}-` / `{a,~{x,}}-` 等) の後に現れる `-` / `+` は tilde の `OLDPWD` / `PWD` 合成で見ない
    - ブレース・チルダ分岐内の `$(case ...)` で case パターンの `)` が brace 走査を早期に閉じる形は追跡しない
    - `read` の `ReadSkipArg` 位置で quote と展開が混在する語 (`''$x`、`"${arr[@]}"`、`"$@"`) の語分割による変数名・`-a` 合成は追跡しない (round 3 の高優先項目)
    - `test` / `[` の `-v` 判定におけるブレース・グロブ・ブラケット合成、および `wait -p` におけるブラケット合成は追跡しない
    - `$(...)` 内のブレース展開は、対応する sequence 式の部分集合 (純粋な ASCII 文字、符号なし 1-4 桁のゼロ埋めなし整数、1-4 桁の step、解釈できない companion `..` group を含まない形) のみを静的に展開する。それ以外 (混合ケース文字範囲、5 桁以上の step、ゼロ埋め・負数・巨大数・不正な companion group で全体が無効化される形) と、実行時 stdout の並べ替え (`tac` / `rev` / `sort` 等) による合成は追跡しない
  - 照合は case-sensitive。case-insensitive な FS (macOS の既定) では `GH`・`GIT` で `gh`・`git` が起動するが、`words` は小文字のリテラルなので dispatcher の対象外になる (子側の照合も小文字のリテラルを前提にする)

### 子の結果をまとめる

- deny が 1 つでもあれば deny、無ければ ask が 1 つでもあれば ask
- 理由文は、同じ文を 1 つにまとめる。複数残れば、子の名前を `[名前]` の見出しにして空行で連結する
- 子の `additionalContext` と `systemMessage` は、判定の有無によらず空行で連結して返す
- 判定 (deny、ask)、`additionalContext`、`systemMessage` のどれも無ければ、stdout を空で返す

### fail の向き

| 状況 | 扱い |
| --- | --- |
| 入力 JSON が壊れている | 全員を起動する |
| command が文字列でない | 全員を起動する |
| コマンド位置が不透明 (opaque) な command | 全員を起動する |
| manifest が読めない | deny |
| dispatcher 経由の子が 0 本 | deny |
| 一時領域を作れない | deny |
| 子を起動できない | deny |
| dispatcher の panic | deny |
| 子が exit 2 | deny。理由は子の stderr |
| 子が 0 と 2 以外の非 0 で終わる | 素通り |
| 子が exit 0 で、出力が JSON として読めない | 素通り |
| 子の timeout | 素通り。子は SIGKILL で止める |
| 子が signal で終わる (timeout 以外) | 素通り。終了コードが取れないため |

- 親が子を起動できないとき、素通りで返すと、fail-close の gate (secret の検査など) の対象まで検査されずに通る。そのため deny に倒す
- 迷ったときに全員を起動する理由は記録なし
- 子の非 0・壊れた出力・timeout を素通りにする理由は記録なし。code のコメントには「素通りが契約」とだけある
- timeout は manifest の子ごとの値で、既定は 10 秒

### 子との受け渡し

- 子の stdin・stdout・stderr はファイルにする。孫 (jq、lint) がパイプを握ったまま残ると、子を kill しても読み取りが返らないため
- stdin には command 全文が入り、secret を含みうる。一時領域は本人だけが読める 0700 で作る

### 終了コード

終了コードは常に 0 で、判定は stdout の JSON で返す。例外は、下の stale 時の exec で、その場合は exec した先の終了コードになる。

子を起動した後に dispatcher が非 0 で抜けると、hook の登録の `||` が退避側を走らせ、子が二重に動く。panic も `catch_unwind` で受けて deny の JSON にし、0 で抜ける。

### binary が source より古いとき

`Cargo.toml`、`Cargo.lock`、`src/main.rs` のどれかが binary より新しいときは、stdin を読む前に exec する。exec 先は取り込み側が置く退避用の script で、build し直させる。

- exec に失敗したら、古い binary のまま続ける。止めるより、古い判定で通す方が害は小さいため
- `BASH_GATES_FRESH` が設定されていれば、新旧の比較を飛ばす。退避用の script が build の直後に付ける

### 環境変数

テストを隔離するために、次の 4 つを読む。

- `BASH_GATES_DIR`: 子の hook の置き場
- `BASH_GATES_MANIFEST`: manifest の path
- `BASH_GATES_FRESH`: 設定されていれば source との新旧の比較を飛ばす
- `HOOK_LOG_FILE`: 子の起動失敗・timeout・signal 終了を記録する hook-events.jsonl の path

### 検証

- 判定部 (`has_word`、`is_opaque`、`strip_quotes`、`strip_command`、`triggered`、`select`) と合成部 (`joined`、`merge`) を Lean のモデル (`lean/BashGates.lean`) に写し、その性質を証明する。証明の対象はモデルで、Rust との一致は `cargo test` が突き合わせ表 (`lean/vectors.txt`) を読んで関数単位で確かめる
- 子の回収と timeout kill の同期状態遷移 (`ChildState` / `ChildSlot`) は Lean (`lean/ChildLifecycle.lean`) で不変条件と安全性を証明し、並列子ゲートと独立プロセスグループ kill の並行性は Alloy (`alloy/procgroup.als`) で有界モデル検査する (いずれも `SIGCHLD` 非無視・孫の同一 PGID 残留等を前提とする)
- OS 境界 (`Command::spawn`・`waitid`/`killpg`/`kill` の実装詳細・猶予超過時の waiter detach・D 状態・スレッド起動失敗時のクリーンアップ)、`stale` 時の `exec`、JSON の解釈は、Lean / Alloy のモデルの対象外。serde と Lean の JSON は重複キーなどで挙動が違いうるので、解釈はモデルに入れない
- 回帰テスト (`tests/bash-gates.test.sh`) は、本物の子を使わない。`BASH_GATES_DIR` に置いた偽の子と小さな manifest で、きっかけ語の照合、合成の規則、timeout 時のプロセスグループ kill と子単体 kill の併用、`SIGCHLD=SIG_IGN` 復帰、一時領域削除を確かめる
- 回帰テストは Lean の証明 (`BashGates.lean` と `ChildLifecycle.lean`) が warning と sorry なしで通ることと、モデルから作り直した表が commit 済みの表と同じことも確かめる。lean が無ければ Lean の検査を、cargo が無ければ binary を使う検査を skip する (Alloy は CI 対象外、手元で検査)
- CI は build と回帰テストを走らせる。commit 5292d80 の時点では、Rust 1.98、Lean v4.35.0、elan v4.2.4 に固定していた

### Rust で書く

律速が interpreter (bash と jq) の起動なので、dispatcher 自体はそれを起動しない binary にする。

他の言語でなく Rust を選んだ理由と、比べた言語は記録なし。

### secret-scan の subcommand を消す

v0.1.2 で足した subcommand の `bash-gates secret-scan` は、commit 89400c9 で別 binary に分けた。subcommand の削除なので、commit f7407c7 で version を minor の 0.2.0 に上げた。

分けた理由と比べた案は [secret-scan の ADR 0002](../../../secret-scan/docs/adr/0002-separate-binary.md) を参照。

## 検討した代替案と捨てた理由

A〜G は、`src/main.rs` のコメントにある理由から起こした案である。当時これらを実際に比べたかは記録なし。

| 案 | 内容 | 捨てた理由 |
| --- | --- | --- |
| A. gate を別々に登録 | hook ごとに Bash の PreToolUse へ登録 | 1 回に約 60 ms 待つ |
| B. きっかけ語を code に持つ | dispatcher に語の一覧を埋め込む | gate を足したときに直し忘れる |
| C. 照合を片方だけに掛ける | 生の command だけ、など | 子の照合の上位集合にならない |
| D. 起動できないときに素通り | manifest の不備などで通す | fail-close の gate の対象が検査されずに通る |
| E. 子とパイプでつなぐ | stdio をパイプにする | 孫が握ると読み取りが返らない |
| F. 失敗時に非 0 で抜ける | panic などを終了コードで返す | 退避側が走り、子が二重に動く |
| G. exec の失敗で止める | 古い binary では判定しない | 古い判定で通す方が害が小さい |
| H. secret-scan を subcommand のまま | 同じ binary に検出器を持つ | secret-scan の ADR 0002 を参照 |

## 影響

### 良い面

- コマンド位置が透明で、きっかけ語の無いコマンドでは、子を 1 本も起動しない。実測 52% は opaque を入れる前の値で、入れた後に子を起動しない割合は記録なし (下の「悪い面」の分だけ減る)
- gate を足すときは manifest に足すだけで、dispatcher の code は変えない
- 親が子を起動できない故障では deny になる。この故障で fail-close の gate の対象が検査されずに通ることは無い
- 判定部と合成部は、Lean のモデルと関数単位で一致を確かめている

### 悪い面

- opaque 判定により、きっかけ語の無いコマンドでも全員起動になる場合が増え、起動費用が上がる。引数位置のバッククォート・算術内の識別子・`[[ -eq ]]`・`bash x.sh` / `source` / `sh -c` / `trap`・`$HOME/bin/x` / `~/bin/x` が当たる。向きは fail-closed (起動しすぎる側) だが、影響は遅延だけではない。きっかけ語が無く、本来は子を起動しなかった `bash x.sh` 等でも子を選ぶため、起動できない子 (ファイルの欠落・実行権なし) があると、親の故障として deny になる (「fail の向き」の「子を起動できない」)
- 子が 0 と 2 以外の非 0 で終わる、exit 0 で出力が壊れている、timeout する、のどれでも素通りになる。その子の gate は、その回は効果を持たない
- exec が失敗すると、source より古い binary の判定で通る
- 子の状態遷移は `ChildLifecycle.lean` と `procgroup.als` で検証し、OS 境界 (実際の `spawn`・`waitid`/`killpg`/`kill`・猶予超過時の waiter detach・スレッド起動失敗時処理)・`stale` 時の `exec`・JSON の解釈はモデル外。cargo が無い環境では、回帰テストのうち binary を使う検査が skip される
- 子を独立プロセスグループ (`process_group(0)`) で起動するため、親 (または親のプロセスグループ) へ送られた `SIGTERM` / `SIGINT` はカーネルから子へ自動伝播しない。親がこれらで終了すると子は独立して残りうる (timeout 時は親が `killpg` の成否に関わらず続けて `kill(pid, SIGKILL)` も発行して子本体と同一プロセスグループの孫を止める)
- command 全文が一時領域のファイルに書かれる。一時領域は `0700` で作り `TempDir` の `Drop` ガードで削除するため、通常終了・panic (`catch_unwind`)・スレッド起動失敗 (既起動の子を kill して deny 返却)・猶予超過 waiter の detach 時も削除に到達する。ただし親への `SIGKILL` や `remove_dir_all` のエラー時は残りうる (削除時のエラーは無視する)
