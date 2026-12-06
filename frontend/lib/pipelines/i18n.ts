/**
 * English and Japanese text of the pipeline screens. The English sentence is the key; a sentence
 * with no Japanese entry is shown in English. Text the server sends (errors, finding titles) stays
 * as the server wrote it.
 */
import { useSyncExternalStore } from 'react';

export type Lang = 'en' | 'ja';

const KEY = 'anaveshak.pipelines.lang';
const listeners = new Set<() => void>();
let current: Lang | null = null;

function read(): Lang {
  if (current) return current;
  try {
    current = window.localStorage.getItem(KEY) === 'ja' ? 'ja' : 'en';
  } catch {
    current = 'en';
  }
  return current;
}

export function setLang(lang: Lang) {
  current = lang;
  try {
    window.localStorage.setItem(KEY, lang);
  } catch {
    /* the choice then lasts for this page only */
  }
  listeners.forEach((listener) => listener());
}

const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
};

export function translate(lang: Lang, text: string, vars?: Record<string, string | number>): string {
  const out = lang === 'ja' ? JA[text] ?? text : text;
  return vars ? out.replace(/\{(\w+)\}/g, (whole, name: string) => String(vars[name] ?? whole)) : out;
}

export function useI18n() {
  const lang = useSyncExternalStore(subscribe, read, () => 'en' as Lang);
  return { lang, t: (text: string, vars?: Record<string, string | number>) => translate(lang, text, vars) };
}

/** What each step is called and does, in words a person without security training understands. */
export const STEP_TEXT: Record<string, { name: string; does: string }> = {
  git_source: { name: 'Your code', does: 'Brings in the code to be checked' },
  recon: { name: 'Discover', does: 'Finds the addresses of your website' },
  asm: { name: 'What is exposed', does: 'Lists what outsiders can reach' },
  network_discovery: { name: 'Network check', does: 'Finds devices and services' },
  sast: { name: 'Code check', does: 'Looks for weak spots in your code' },
  sca: { name: 'Library check', does: 'Looks for old, risky libraries' },
  secrets: { name: 'Hidden passwords', does: 'Looks for passwords left in files' },
  cspm: { name: 'Cloud settings', does: 'Looks for unsafe cloud setup' },
  container: { name: 'Container check', does: 'Looks at how the app is packaged' },
  code_audit: { name: 'Full code review', does: 'Reviews the whole code base' },
  web_scan: { name: 'Website check', does: 'Tests your website' },
  authz_diff: { name: 'Who can see what', does: 'Compares two user accounts' },
  auth_dast: { name: 'Signed-in check', does: 'Tests the app after signing in' },
  scanner_module: { name: 'Special check', does: 'Runs one chosen specialist test' },
  purple_phase: { name: 'Team exercise', does: 'Runs a controlled practice attack' },
  mobile: { name: 'Mobile app check', does: 'Inspects an Android or iPhone app' },
  binary: { name: 'Program file check', does: 'Inspects a program file' },
  verify: { name: 'Filter results', does: 'Removes repeats and small items' },
  gate: { name: 'Pass or fail', does: 'Decides if it is OK to release' },
  report: { name: 'Report', does: 'Writes the final document' },
};

const JA: Record<string, string> = {
  // steps
  'Your code': 'ソースコード', 'Brings in the code to be checked': '診断するコードを取り込みます',
  Discover: '調査・探索', 'Finds the addresses of your website': 'Webサイトのアドレスを探します',
  'What is exposed': '公開範囲', 'Lists what outsiders can reach': '外部からアクセスできるものを一覧にします',
  'Network check': 'ネットワーク調査', 'Finds devices and services': '機器とサービスを探します',
  'Code check': 'コード診断', 'Looks for weak spots in your code': 'コードの弱点を探します',
  'Library check': 'ライブラリ診断', 'Looks for old, risky libraries': '古くて危険なライブラリを探します',
  'Hidden passwords': '機密情報の検出', 'Looks for passwords left in files': 'ファイルに残ったパスワードを探します',
  'Cloud settings': 'クラウド設定診断', 'Looks for unsafe cloud setup': '危険なクラウド設定を探します',
  'Container check': 'コンテナ診断', 'Looks at how the app is packaged': 'アプリのパッケージ設定を確認します',
  'Full code review': 'コード監査', 'Reviews the whole code base': 'コード全体を確認します',
  'Website check': 'Webサイト診断', 'Tests your website': 'Webサイトをテストします',
  'Who can see what': '権限の比較', 'Compares two user accounts': '2つのアカウントを比較します',
  'Signed-in check': 'ログイン後診断', 'Tests the app after signing in': 'ログイン後の画面をテストします',
  'Special check': '専門診断', 'Runs one chosen specialist test': '選んだ専門テストを実行します',
  'Team exercise': 'チーム演習', 'Runs a controlled practice attack': '管理された模擬攻撃を実行します',
  'Mobile app check': 'モバイルアプリ診断', 'Inspects an Android or iPhone app': 'AndroidやiPhoneのアプリを調べます',
  'Program file check': 'バイナリ解析', 'Inspects a program file': 'プログラムファイルを調べます',
  'Filter results': '結果の絞り込み', 'Removes repeats and small items': '重複と軽微な項目を除きます',
  'Pass or fail': '合否判定', 'Decides if it is OK to release': 'リリースしてよいか判定します',
  Report: 'レポート', 'Writes the final document': '最終レポートを作成します',
  // groups
  Source: '入力', Discovery: '探索', Code: 'コード', Application: 'アプリ', Team: 'チーム', Artifact: 'ファイル', Process: '処理', Output: '出力',

  // modes and toolbar
  Easy: 'かんたん', Canvas: 'キャンバス', View: '表示', Language: '言語',
  'Open pipeline': 'パイプラインを開く', 'Unsaved pipeline': '未保存のパイプライン', Saved: '保存済み', Templates: 'テンプレート',
  'Blank pipeline': '空のパイプライン', 'New pipeline': '新しいパイプライン', 'Pipeline name': 'パイプライン名',
  'Run history': '実行履歴', 'Add step': 'ステップ追加', Close: '閉じる', Tidy: '整列', Import: '読み込み', Export: '書き出し',
  'Full screen': '全画面', 'Exit full screen': '全画面を終了', Delete: '削除', Save: '保存', Run: '実行', 'Save and run': '保存して実行',
  'Cancel run': '実行を中止', Dismiss: '閉じる', Replay: '再生', 'Show result': '結果を表示',
  '{done} of {total} steps': '{total}ステップ中 {done} 完了', 'Gate passed': '判定: 合格', 'Gate failed': '判定: 不合格', 'Gate inconclusive': '判定: 保留',
  'Delete this pipeline and its run history? Scan records are kept.': 'このパイプラインと実行履歴を削除しますか？診断記録は残ります。',
  'Press "Add step" to begin.': '「ステップ追加」を押して始めてください。', 'Search steps': 'ステップを検索', 'No step matches.': '該当するステップがありません。',

  // node card
  Ready: '準備完了', 'Needs setup': '設定が必要', Waiting: '待機中', 'Checking…': '診断中…', Done: '完了', 'Did not finish': '未完了',
  Skipped: 'スキップ', Stopped: '停止', 'Nothing found': '問題なし', '{n} serious': '重大 {n}件', '{n} smaller': '軽微 {n}件',
  '{n} found': '{n}件', Passed: '合格', Failed: '不合格', Unclear: '判定保留', 'Add the next step': '次のステップを追加',
  'Insert a step here': 'ここにステップを挿入', 'Remove connection': '接続を削除', 'Type it here': 'ここに入力',

  'Allowed: {limits}': '許容数: {limits}', 'Keeps {level} and above': '重大度「{level}」以上を残す', 'File attached': 'ファイル添付済み',

  // inspector and setup
  'Your name for this step': 'このステップの名前', Duplicate: '複製', Remove: '削除', Settings: '設定', Result: '結果',
  'Requires the {permission} permission.': '{permission} 権限が必要です。', 'Open scan record': '診断記録を開く', 'Download report': 'レポートをダウンロード',
  'Nothing was reported.': '報告はありません。', 'Run summary': '実行の概要', Status: '状態', 'Quality gate': '品質ゲート', Started: '開始', Duration: '所要時間',
  'Findings from scanners': '診断で見つかった項目', 'Select a step to see its details.': 'ステップを選ぶと詳細が表示されます。',
  'Select…': '選択…', 'Nothing available yet': '選択できる項目がありません', 'No limit': '制限なし', 'Uploading…': 'アップロード中…',
  'Repository URL': 'リポジトリURL', 'Branch or tag': 'ブランチまたはタグ', Domain: 'ドメイン', 'IP or CIDR': 'IPまたはCIDR', URL: 'URL', Target: '対象',
  'Campaign ID': 'キャンペーンID', 'Deep dataflow pass': '詳細データフロー解析', 'File type': 'ファイル形式', 'Scan profile': '診断プロファイル',
  'Endpoints (one URL per line)': 'エンドポイント（1行に1つ）', 'Role A login profile': 'ロールAのログイン設定', 'Role B login profile': 'ロールBのログイン設定',
  'Login profile': 'ログイン設定', 'Second role (optional)': '2つ目のロール（任意）', Module: 'モジュール', 'Options (JSON, no secrets)': 'オプション（JSON、秘密情報なし）',
  'Run and phase': '実行とフェーズ', 'APK or IPA file': 'APKまたはIPAファイル', 'Binary file': 'バイナリファイル', 'Analysis profile': '解析プロファイル',
  'Minimum severity': '最低重大度', 'Keep needs-review findings': '要確認の項目を残す', 'Max critical': '緊急の上限', 'Max high': '高の上限', 'Max medium': '中の上限',
  'Finish setup to run': '実行する前に設定してください', 'Fill what these steps need, or remove a step you do not want.': '必要な項目を入力するか、不要なステップを削除してください。',
  'Remove step': 'ステップを削除', 'No step is left that needs setup.': '設定が必要なステップはありません。', 'Run now': '今すぐ実行',
  'Complete the required fields marked *.': '* の必須項目を入力してください。',

  // authorize
  'Authorize this target': 'この対象を許可する', 'Authorize {target}': '{target} を許可', 'Engagement or reason *': '案件名または理由 *',
  'Valid for (days)': '有効期間（日）', 'I own this system or have written permission to test it.': 'このシステムは自社のもの、または書面で許可を得ています。',
  Authorize: '許可する', Cancel: 'キャンセル', '{target} is now authorized.': '{target} を許可しました。',
  'Only an administrator can authorize {target}.': '{target} を許可できるのは管理者のみです。', 'Authorized targets': '許可済み対象',
  'Checking permission…': '許可を確認中…', 'Authorized and ready to run.': '許可済みです。実行できます。',

  // easy mode
  'What do you want to check?': '何を診断しますか？',
  'Pick one. You will get a clear answer and the next step. No security knowledge needed.': '1つ選んでください。結果と次にすることがわかります。専門知識は不要です。',
  'Check my code': 'コードを診断', 'Find security problems before you release.': 'リリース前にセキュリティの問題を見つけます。',
  'Check my libraries': 'ライブラリを診断', 'Find third-party packages with known weaknesses.': '既知の弱点がある外部パッケージを見つけます。',
  'Check a website': 'Webサイトを診断', 'Test a web application you are allowed to test.': '許可されたWebアプリをテストします。',
  'Check a mobile app': 'モバイルアプリを診断', 'Inspect an Android or iPhone app file.': 'AndroidやiPhoneのアプリファイルを調べます。',
  Start: '開始', 'First time here?': '初めての方は', 'Try practice mode': '練習モードを試す', 'with sample data. Nothing is scanned.': '（サンプルデータ。実際の診断は行いません）',
  'Recent checks': '最近の診断', Blocked: 'ブロック', Checking: '診断中', 'All checks': '診断一覧',
  'Practice mode · sample data only · nothing is scanned': '練習モード・サンプルデータのみ・診断は行いません',
  'Where is the code?': 'コードはどこにありますか？', 'The Git address of the repository.': 'リポジトリのGitアドレスです。',
  'Which website?': 'どのWebサイトですか？', 'It must be on the authorized targets list.': '許可済み対象の一覧に含まれている必要があります。',
  'Upload the app file': 'アプリファイルをアップロード', 'An .apk or .ipa file.': '.apk または .ipa ファイル。',
  'How carefully?': 'どのくらい詳しく？', Quick: 'クイック', Standard: '標準', Thorough: '徹底', Recommended: 'おすすめ',
  'The fastest useful answer.': '最短で役立つ結果。', 'Recommended for every release.': 'リリースのたびにおすすめ。', 'Everything available. Takes longest.': 'すべて実行。時間がかかります。',
  'Will run:': '実行内容:', 'Blocks on any critical problem.': '緊急の問題が1件でもあればブロックします。',
  'Blocks on any critical or high problem.': '緊急または高の問題が1件でもあればブロックします。',
  'Before you can run': '実行前の確認', 'Target given': '対象を入力済み', 'You are allowed to run this check': 'この診断は実行できます',
  'Asking the server…': 'サーバーに確認中…', 'Permission and target check': '許可と対象の確認',
  'Only approved targets can be tested. No scan has started.': '診断できるのは許可された対象だけです。診断は始まっていません。',
  'Start check': '診断を開始', 'Loading…': '読み込み中…', 'Connection lost. This status may be out of date.': '接続が切れました。表示が古い可能性があります。',
  Stop: '停止', 'Check again': 'もう一度診断',
  'Progress · {done} of {total} steps': '進行状況・{total}ステップ中 {done} 完了', 'What was checked': '診断した内容',
  waiting: '待機中', done: '完了', running: '実行中', failed: '失敗', skipped: 'スキップ', cancelled: '中止', completed: '完了', pending: '待機中',
  'no longer found': '解消', 'new since last time': '前回から新規', 'still open': '未対応', 'What could not be checked': '診断できなかった内容',
  'What to fix, most serious first': '修正する項目（重大な順）', 'Show fewer': '少なく表示', 'Show all {n}': 'すべて表示（{n}件）', 'How to fix': '修正方法',
  'What it means': '意味', 'Where it is': '場所', 'How to fix it': '直し方', 'Technical details': '技術的な詳細',
  'Found by {check} · rule {rule}': '検出元: {check}・ルール {rule}', 'not yet confirmed, a person should review it': '未確定。人による確認が必要です',
  'Open the full scan record': '診断記録の全体を開く', line: '行',

  // severity
  critical: '緊急', high: '高', medium: '中', low: '低', info: '情報',

  // check names
  'Fetching your code': 'コードを取得', 'Mapping the website': 'サイトを調査', 'Code weaknesses': 'コードの弱点', 'Third-party libraries': '外部ライブラリ',
  'Leaked passwords and keys': '漏れたパスワードと鍵', 'Code quality audit': 'コード品質監査', 'Cloud setup files': 'クラウド設定ファイル',
  'Container files': 'コンテナファイル', 'Website tests': 'Webサイトのテスト', 'Mobile app inspection': 'モバイルアプリの検査',
  'Removing duplicates': '重複を除去', 'Applying your release rule': 'リリース基準を適用', 'Writing the report': 'レポート作成',

  // verdicts
  'Checking now': '診断中です', 'You can leave this page and come back.': 'このページを離れても大丈夫です。',
  'You stopped this check': '診断を停止しました', 'Nothing was decided. Start it again when ready.': '判定はされていません。準備ができたら再実行してください。',
  'Do not release yet': 'まだリリースしないでください',
  '{n} serious problems break your release rule. Start with the first one below.': '重大な問題が{n}件あり、リリース基準を満たしません。下の最初の項目から対応してください。',
  'Passed your release rule': 'リリース基準に合格',
  'The checks that ran found nothing that breaks the rule. This is not proof that no weakness exists.': '実行した診断では基準違反は見つかりませんでした。弱点がないことの証明ではありません。',
  'Cannot say yet': 'まだ判定できません', 'Part of the checking did not complete, so a safe answer is not possible.': '一部の診断が完了しなかったため、安全とは判定できません。',
  'The check did not finish': '診断が完了しませんでした', 'No decision was made. See what went wrong below.': '判定はされていません。下で原因を確認してください。',

  // advice
  'A password, key or token is written inside the code. Anyone who can read the code can use it.': 'パスワードや鍵がコード内に書かれています。コードを読める人は誰でも使えます。',
  'Cancel or rotate this credential at the provider first.': 'まず提供元でこの認証情報を無効化または再発行してください。',
  'Remove it from the code and load it from a secret store.': 'コードから削除し、シークレットストアから読み込んでください。',
  'Run this check again.': 'もう一度診断してください。',
  'A library your app uses has a publicly known weakness.': '利用中のライブラリに公開された弱点があります。',
  'Upgrade the library to a fixed version.': '修正済みのバージョンに更新してください。',
  'If no fix exists, check whether your app uses the affected part.': '修正版がない場合は、該当部分を使っているか確認してください。',
  'A pattern in your own code could let an attacker misuse it.': '自社コードに攻撃者が悪用できる書き方があります。',
  'Open the file at the line shown.': '表示された行のファイルを開いてください。',
  'Validate input and use safe library functions instead of building commands or queries from text.': '入力を検証し、文字列でコマンドやクエリを組み立てず安全な関数を使ってください。',
  'The audit found code that needs a person to review it.': '人による確認が必要なコードが見つかりました。',
  'Fix it, or record why it is acceptable.': '修正するか、許容する理由を記録してください。',
  'A cloud setup file would create a resource with a risky setting.': 'クラウド設定ファイルに危険な設定があります。',
  'Open the file shown.': '表示されたファイルを開いてください。',
  'Remove public access and turn on encryption and logging where reported.': '公開アクセスを削除し、指摘箇所の暗号化とログを有効にしてください。',
  'A container file has a setting that weakens isolation.': 'コンテナ設定に分離を弱める項目があります。',
  'Pin image versions, do not run as root and avoid privileged options.': 'イメージのバージョンを固定し、rootで実行せず、特権オプションを避けてください。',
  'The live website behaved in a way that may be exploitable.': '稼働中のサイトに悪用される可能性がある動作がありました。',
  'Open the scan record to see the request and response.': '診断記録でリクエストと応答を確認してください。',
  'Fix the server or application setting.': 'サーバーまたはアプリの設定を修正してください。',
  'The app package contains a risky setting or data.': 'アプリに危険な設定やデータがあります。',
  'Change the app setting named in the finding.': '指摘されたアプリ設定を変更してください。',
  'Build the app again and upload the new file.': 'アプリを再ビルドして新しいファイルをアップロードしてください。',
  'A security check reported this item.': 'セキュリティ診断がこの項目を報告しました。',
  'Review the evidence.': '証拠を確認してください。', 'Fix it and run the check again.': '修正してもう一度診断してください。',

  // journey
  'You give': '入力', 'We check': '診断', 'You get': '結果', 'Your answer appears here': '結果はここに表示されます',
  '{n} problems to look at': '確認する問題 {n}件', 'No problems found in what was checked': '診断した範囲では問題は見つかりませんでした',
};

export const HAS_JA = (text: string) => text in JA;
