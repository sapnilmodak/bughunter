"""
English and Japanese text of the client reports. The English sentence is the key;
text with no entry (file names, code, scanner messages) is shown as it is.
"""

from __future__ import annotations

import contextlib
from contextvars import ContextVar
from typing import Any, Dict, Iterator, Tuple

LANGUAGES = ("en", "ja")
_LANG: ContextVar[str] = ContextVar("report_language", default="en")


def language() -> str:
    return _LANG.get()


@contextlib.contextmanager
def report_language(lang: str) -> Iterator[str]:
    if lang not in LANGUAGES:
        raise ValueError(f"Unsupported report language: {lang!r}")
    token = _LANG.set(lang)
    try:
        yield lang
    finally:
        _LANG.reset(token)


def tr(text: str, **values: Any) -> str:
    out = JA.get(text, text) if _LANG.get() == "ja" else text
    return out.format(**values) if values else out


JA: Dict[str, str] = {
    "Code Audit Professional Report": "コード監査レポート",
    "Code Audit Report": "コード監査レポート",
    "Unified Repo Review Professional Report": "リポジトリ統合レビューレポート",
    "Unified Repo Review": "リポジトリ統合レビュー",
    "Security Intelligence Platform": "セキュリティ・インテリジェンス・プラットフォーム",
    "CONFIDENTIAL": "社外秘",
    "Distribution is limited to the intended recipient. Findings describe the reviewed snapshot only.":
        "本書の配布は宛先の受領者に限ります。検出結果はレビューした時点のスナップショットのみを対象とします。",
    "Contents": "目次",
    "Subject": "対象", "Revision": "リビジョン", "Report ID": "レポートID", "Generated": "作成日時",
    "Not recorded": "記録なし", "Uploaded source snapshot": "アップロードされたソース",
    "Verdict not recorded": "判定の記録なし",
    # verdicts
    "Not production ready": "本番投入不可",
    "Needs remediation": "修正が必要",
    "No proven issues - review pending": "実証された問題なし(レビュー待ち)",
    "No blocking issues found": "ブロックする問題は検出されていません",
    "Production ready": "本番投入可能",
    # headings
    "1. Executive summary": "1. エグゼクティブサマリー",
    "2. Scope and methodology": "2. 対象範囲と手法",
    "3. Proven findings": "3. 実証された検出事項",
    "4. Items needing review": "4. レビューが必要な項目",
    "5. Supply chain, workflow and build evidence": "5. サプライチェーン・ワークフロー・ビルドの確認事項",
    "Findings by severity": "重大度別の検出件数", "Priority actions": "優先対応事項",
    "Confidence levels": "確度の区分", "Severity levels": "重大度の区分", "Limitations": "制約事項",
    "Dependency observations": "依存関係に関する所見", "Workflow gaps to verify": "確認が必要なワークフロー上の不足",
    "Build and test warnings": "ビルドとテストの警告", "Release gate": "リリースゲート",
    # tiles and columns
    "PROVEN FINDINGS": "実証された検出事項", "PROVEN CRITICAL + HIGH": "実証済み(緊急+高)",
    "NEEDS REVIEW": "要レビュー", "CI GATE": "CIゲート", "PASS": "合格", "FAIL": "不合格",
    "Severity": "重大度", "Proven (listed)": "実証済み(掲載)", "Needs review (listed)": "要レビュー(掲載)",
    "ID": "ID", "Location": "場所", "Action": "対応内容", "Level": "区分", "Meaning": "意味",
    "Observation": "所見", "Source": "出所", "Step": "手順", "Detail": "詳細", "Data flow": "データフロー",
    "Evidence": "根拠コード", "Weakness": "脆弱性の種類", "Rule": "ルール", "Engine": "エンジン",
    "Evidence basis": "判定の根拠", "Description": "説明", "Impact": "影響", "Remediation": "修正方法",
    "Verification": "確認方法", "Scanner message": "スキャナーの原文",
    "Result": "結果", "Threshold": "しきい値", "Blocking findings": "ブロック対象の件数",
    "Review items at threshold": "しきい値以上の要レビュー件数",
    "Critical": "緊急", "High": "高", "Medium": "中", "Low": "低", "Info": "情報",
    "Proven": "実証済み", "Needs review": "要レビュー", "None recorded.": "記録はありません。",
    "No review items.": "レビュー対象の項目はありません。",
    "No finding was proven, so no action is mandated by this review. Work through the review items before treating the code as clear.":
        "実証された検出事項はないため、本レビューで必須となる対応はありません。安全と判断する前に要レビュー項目を確認してください。",
    "No proven findings. This does not show that the code is free of defects.":
        "実証された検出事項はありません。これはコードに欠陥がないことを示すものではありません。",
    "Not proven. Each item needs a reviewer decision and may be a false positive.":
        "未実証の項目です。それぞれレビュー担当者の判断が必要で、誤検知の可能性があります。",
    # scope
    "Files analysed": "解析ファイル数", "Files skipped": "除外ファイル数", "Reviewer mode": "レビューモード",
    "Languages": "言語", "Completeness": "網羅性",
    "The finding list was truncated at the engine limit.": "検出一覧はエンジンの上限で打ち切られています。",
    "The scanner holds direct evidence, such as a fully traced source-to-sink path, a recognised credential format or a fact decidable from the code. Static analysis can still be wrong: confirm before acting on a high-impact item.":
        "入力元から危険な処理までを追跡できた経路、既知の認証情報の形式、コードから判定できる事実など、直接の根拠がある項目です。静的解析は誤ることがあるため、影響の大きい項目は対応前に確認してください。",
    "A signal worth a reviewer's decision. It is not proven, does not by itself block a release and may be a false positive.":
        "レビュー担当者の判断を要する兆候です。実証されておらず、単独ではリリースを止めず、誤検知の可能性があります。",
    "Full system or data compromise is plausible.": "システム全体やデータが侵害されるおそれがあります。",
    "Sensitive data or functionality is exposed.": "機密データや重要な機能が危険にさらされます。",
    "The security or reliability posture is weakened.": "セキュリティや信頼性が低下します。",
    "Hardening or hygiene item.": "堅牢化や保守上の改善項目です。",
    "Observation with no direct risk claimed.": "直接のリスクを指摘しない所見です。",
    "This is a static review of the uploaded snapshot. The code was not executed.":
        "アップロードされたスナップショットの静的レビューです。コードは実行していません。",
    "No result here shows that the code is free of defects; classes of weakness exist that static analysis does not detect.":
        "本結果はコードに欠陥がないことを示すものではありません。静的解析では検出できない弱点があります。",
    "Runtime configuration, infrastructure and third-party services outside the snapshot were not assessed.":
        "実行時の設定、インフラ、スナップショット外の外部サービスは評価していません。",
    "This report is not a penetration test or a compliance certification.":
        "本書はペネトレーションテストやコンプライアンス認証ではありません。",
    "Scanner messages, file names and code are shown in their original language.":
        "スキャナーのメッセージ、ファイル名、コードは原文のまま掲載しています。",
    # workbook
    "Summary": "サマリー", "Proven Findings": "実証済み検出事項", "Review Items": "要レビュー項目",
    "Remediation Tracker": "対応管理表", "Dependencies": "依存関係", "Workflow Gaps": "ワークフロー不足",
    "Build and Test": "ビルドとテスト", "Methodology": "手法",
    "Total": "合計", "Listed findings by severity": "重大度別の掲載件数",
    "CWE": "CWE", "File": "ファイル", "Line": "行", "Finding": "検出内容", "Code evidence": "根拠コード",
    "Priority": "優先度", "Status": "状況", "Owner": "担当者", "Target date": "期限", "Notes": "備考",
    "Confidence": "確度", "Type": "種類", "Item": "項目", "Warning": "警告", "Manifest": "マニフェスト",
    "Test file": "テストファイル", "Limitation": "制約事項",
    "Open": "未対応", "In progress": "対応中", "Fixed - pending verification": "修正済み(確認待ち)",
    "Verified": "確認済み", "Risk accepted": "リスク受容", "False positive": "誤検知",
    "No proven findings to track.": "管理対象の実証済み検出事項はありません。",
    "Proven findings only. Priority follows severity; owner and dates are yours to set.":
        "実証済みの検出事項のみ。優先度は重大度に基づきます。担当者と期限は記入してください。",
    "Dependency and supply-chain observations.": "依存関係とサプライチェーンに関する所見。",
    "Heuristic observations that need verification.": "ヒューリスティックによる要確認の所見。",
    "Manifests, tests and warnings seen in the snapshot.": "スナップショット内のマニフェスト、テスト、警告。",
    "How to read this report.": "本レポートの読み方。",
    # dynamic sentences
    "Showing {shown} of {total}. The full list is available in the platform and in the SARIF export.":
        "{total}件中{shown}件を掲載しています。全件はプラットフォームとSARIF出力で確認できます。",
    "Page {page} of {pages}": "{page} / {pages} ページ",
    "proven findings at {level} or above": "実証済みの検出事項({level}以上)",
    "{verdict}: {blocking} proven finding(s) at {level} or above; {review} review item(s) at that level.":
        "{verdict}:{level}以上の実証済み検出事項 {blocking}件、同水準の要レビュー項目 {review}件。",
    "{proven} proven finding(s), of which {severe} critical or high. {review} item(s) need a reviewer decision. This static review does not show that the code is free of defects.":
        "実証された検出事項は{proven}件(うち緊急・高は{severe}件)です。{review}件はレビュー担当者の判断が必要です。本静的レビューはコードに欠陥がないことを示すものではありません。",
    "Direct evidence held by the scanner.": "スキャナーが直接の根拠を保持しています。",
}

# Japanese guidance per kind of finding: name, impact, remediation, verification.
_GUIDANCE_JA: Dict[str, Tuple[str, str, str, str]] = {
    "secret": ("認証情報のハードコード", "認証情報が漏えいし、不正アクセスや不正利用につながるおそれがあります。",
               "認証情報を失効・再発行し、ソースと履歴から削除してシークレット管理の仕組みから読み込んでください。",
               "CIにシークレットスキャンを追加し、再混入しないことを確認してください。"),
    "dead": ("未使用または到達不能なコード", "保守コストが増え、古いロジックが見落とされる原因になります。",
             "不要なコードを削除するか、必要な場合は正しく呼び出してください。",
             "削除後にビルド、リンター、テストを実行して影響がないことを確認してください。"),
    "89": ("SQLインジェクション", "データベースの読み取りや改ざんにつながるおそれがあります。",
           "値は必ずプレースホルダー(バインド変数)で渡してください。", "攻撃文字列を使った回帰テストを追加してください。"),
    "78": ("OSコマンドインジェクション", "サーバー上で任意のコマンドが実行されるおそれがあります。",
           "シェルを使わず、固定のプログラムと引数の配列で実行してください。", "区切り文字を含む入力の回帰テストを追加してください。"),
    "79": ("クロスサイトスクリプティング", "利用者のブラウザーで悪意あるスクリプトが実行されるおそれがあります。",
           "出力先の文脈に合わせてエスケープしてください。", "スクリプトを含む入力が無害化されることを確認してください。"),
    "22": ("パストラバーサル", "想定外のファイルが読み書きされるおそれがあります。",
           "ファイル名のみに限定するか、正規化後に基準ディレクトリ内であることを確認してください。", "「../」を含む入力の回帰テストを追加してください。"),
    "918": ("サーバーサイドリクエストフォージェリ(SSRF)", "内部ネットワークやメタデータサービスへ到達されるおそれがあります。",
            "接続先を許可リストで制限してください。", "内部アドレス宛ての要求が拒否されることを確認してください。"),
    "502": ("安全でないデシリアライゼーション", "任意のコードが実行されるおそれがあります。",
            "信頼できないデータはJSONなどの安全な形式で扱ってください。", "細工したデータが拒否されることを確認してください。"),
    "611": ("XML外部実体参照(XXE)", "ファイルの読み取りや内部への要求につながるおそれがあります。",
            "外部実体とDTDの処理を無効にしてください。", "外部実体を含むXMLが拒否されることを確認してください。"),
    "601": ("オープンリダイレクト", "利用者がフィッシングサイトへ誘導されるおそれがあります。",
            "遷移先を許可リストで制限してください。", "外部URLへの遷移が拒否されることを確認してください。"),
    "94": ("コードインジェクション", "任意のコードが実行されるおそれがあります。",
           "外部データをコードとして評価しないでください。", "式を含む入力の回帰テストを追加してください。"),
    "90": ("LDAPインジェクション", "認証の回避や情報の漏えいにつながるおそれがあります。",
           "LDAPフィルターの特殊文字をエスケープしてください。", "特殊文字を含む入力の回帰テストを追加してください。"),
    "643": ("XPathインジェクション", "意図しないデータが参照されるおそれがあります。",
            "XPath変数を使用してください。", "特殊文字を含む入力の回帰テストを追加してください。"),
    "501": ("信頼境界の違反", "未検証の値が信頼済みとして扱われるおそれがあります。",
            "検証してからセッションに保存してください。", "不正な値が保存されないことを確認してください。"),
    "weakcrypto": ("弱い暗号方式または乱数", "データの解読や値の推測につながるおそれがあります。",
                   "現行の安全なアルゴリズムと暗号学的に安全な乱数を使用してください。", "弱いアルゴリズムが使われていないことをCIで確認してください。"),
    "614": ("安全でないCookie設定", "Cookieが平文通信で盗まれるおそれがあります。",
            "Secure属性を設定してください。", "応答のCookie属性を確認してください。"),
    "dependency": ("依存関係の管理", "未確認のコードが本番ビルドに取り込まれるおそれがあります。",
                   "バージョンを固定し、ロックファイルをコミットしてください。", "CIでロックファイル固定のインストールと脆弱性確認を実行してください。"),
    "other": ("実装上の確認事項", "機能が未完成、モック、または想定どおりに接続されていない可能性があります。",
              "該当箇所を確認し、本来の実装に置き換えてください。", "該当する処理を通るテストを追加してください。"),
}
_CWE_KIND = {"564": "89", "77": "78", "88": "78", "80": "79", "95": "94", "798": "secret", "259": "secret",
             "321": "secret", "326": "weakcrypto", "327": "weakcrypto", "328": "weakcrypto", "330": "weakcrypto",
             "338": "weakcrypto", "1004": "614"}


def guidance_ja(item: Dict[str, Any]) -> Tuple[str, str, str, str]:
    text = f"{item.get('category') or ''} {item.get('rule_id') or ''}".lower()
    digits = "".join(c for c in str(item.get("cwe") or "").split(":")[0] if c.isdigit())
    if any(word in text for word in ("secret", "credential", "api_key", "private_key")):
        kind = "secret"
    elif any(word in text for word in ("orphan", "unused", "unreachable", "unimported", "unreferenced")):
        kind = "dead"
    elif _CWE_KIND.get(digits, digits) in _GUIDANCE_JA:
        kind = _CWE_KIND.get(digits, digits)
    elif "dependency" in text or str(item.get("module")) == "dependency_risk":
        kind = "dependency"
    else:
        kind = "other"
    return _GUIDANCE_JA[kind]
