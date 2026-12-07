# 多法域法規對照矩陣 v0.1
基準 c4a39b5d6dc8468ffae1d740660d8ffe9a98df10；2026-12-07；初步研究，非法律意見。以下為主題級對照，非逐條正式合規審查。
| ID | 法域 | 來源/效力 | 適用性及控制 | 證據候選 | 缺口/狀態 |
|---|---|---|---|---|---|
| TW-01 | 台灣 | FSC 金融AI指引 2024；行政指導 | 金融機構治理問責、人工監督 | tests/vnext/test_authorization_engine.py; tests/test_decision_evidence_contract.py | 銀行責任及核准流程；PARTIAL |
| TW-02 | 台灣 | 同上 | 公平、客戶權益、透明 | tests/test_fiduciary_jurisdiction_pack.py | 真實資料公平性及揭露；OPEN |
| TW-03 | 台灣 | 同上 | 穩健安全、第三方及生命週期 | SEC-01B run 47808072496; tests/vnext/test_model_change_assurance.py | 壓力、DR、供應商管理、KMS；PARTIAL |
| TW-04 | 台灣 | AI基本法、個資法、金融委外規範；法律/規範 | 依部署用途與資料流確認 | 尚無正式法律意見 | 法遵逐條審查；OPEN |
| US-01 | 美國 | Fed SR 26-2 (2026-04-17) 監理指引，取代 SR11-7 | 傳統及非生成非代理模型風險；不可直接套用至生成代理AI | tests/vnext/test_model_change_assurance.py | 模型清冊、獨立驗證、適用範圍；PARTIAL |
| US-02 | 美國 | NIST AI RMF；自願框架 | Govern/Map/Measure/Manage | 決策證據及風險路由候選 | 影響評估、測量、治理；OPEN |
| US-03 | 美國 | ECOA/Reg B、FCRA、州法；視用途適用 | 信貸公平、不利決策通知及資料權利 | 無正式證據 | 法律審查、群體驗證；OPEN |
| SG-01 | 新加坡 | MAS AI Risk Management Guidelines 2026-10-07；監理指引 | 金融機構AI治理、風險及控制 | tests/vnext/test_authorization_engine.py; tests/vnext/test_model_change_assurance.py | 適用與過渡日期確認；PARTIAL |
| SG-02 | 新加坡 | IMDA Model AI Governance Framework；自願指引 | 生成式/代理AI人工責任、授權 | tests/test_ai_command_validation.py | 實際工具越權與人工接管；PARTIAL |
| SG-03 | 新加坡 | PDPA、金融外包及技術風險規範 | 資料流與供應商 | 未確認 | 本地法律審查；OPEN |
| ASEAN-01 | 東南亞 | ASEAN AI Governance and Ethics Guide 2024、GenAI expanded 2025；非拘束性指引 | 治理、安全、公平及透明 | SEC-01B及決策證據候選 | 國別法律與測試；OPEN |
| JP-01 | 日本 | FSA AI Discussion Paper v1.1 2026-03-03；討論文件 | 金融AI健全利用、風險治理 | tests/vnext/test_model_change_assurance.py | 日本金融機構責任與獨立驗證；PARTIAL |
| JP-02 | 日本 | APPI、AI事業者指引；法律/指引 | 個資及治理 | 未確認 | 版本與適用性審查；OPEN |
| EU-01 | 歐盟 | AI Act；法規 | 先判定提供者/部署者及高風險用途；信用評估可能屬Annex III | tests/test_decision_evidence_contract.py; tests/vnext/test_authorization_engine.py | 技術文件、風險、資料、監督及符合性程序；PARTIAL |
| EU-02 | 歐盟 | GDPR；法規 | 個資、自動化決策及DPIA視用途 | 未確認 | 法律依據、權利、資料流；OPEN |
| EU-03 | 歐盟 | DORA；法規 | 金融ICT風險、第三方、韌性 | SEC-01B工程隔離 | DR、事件管理、合約；PARTIAL |
## 官方來源索引（2026-12-07）
TW https://www.cip.gov.tw/zh-tw/news/data-list/EF33C0A18B5B5623/EDBA26F819210681A927788B7B14CDD7-info.html
US https://www.federalreserve.gov/supervisionreg/srletters/sr2602.htm ; https://www.nist.gov/itl/ai-risk-management-framework
SG https://www.mas.gov.sg/regulation/guidelines/guidelines-on-artificial-intelligence-risk-management-for-financial-institutions ; https://www.digitalgateway.gov.sg/our-resources/artificial-intelligence/
ASEAN https://asean.org/book/asean-guide-on-ai-governance-and-ethics/ ; https://asean.org/book/expanded-asean-guide-on-ai-governance-and-ethics-generative-ai/
JP https://www.fsa.go.jp/en/news/2026/20260303/aidp.html
EU https://digital-strategy.ec.europa.eu/en/policies/enforcement-ai-act ; https://eur-lex.europa.eu/eli/reg/2016/679/oj ; https://eur-lex.europa.eu/eli/reg/2022/2554/oj
EU官方現行時程：Annex III 2027-12-02、嵌入受規管產品2028-08-02；逐條適用仍須法律審查。
ASEAN國別預留：BN KH ID LA MY MM PH TH TL VN，SG獨立；各國資格、法律及生效日期未核實，不得宣稱覆蓋。
每列後續須補條文/版本、生效日期、證據SHA、測試結果、責任人、審查者、簽署日期；目前檔名只是候選證據，未逐項審計。
