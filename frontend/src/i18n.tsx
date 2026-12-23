import React, { createContext, useContext, useEffect, useMemo, useState } from 'react';

export type Lang = 'en' | 'ar';

const DICT: Record<Lang, Record<string, string>> = {
  en: {
    tagline: 'Discover. Analyze. Secure.', scanOnly: 'Scan only websites you own or are explicitly authorized to test.',
    nav_dashboard: 'Dashboard', nav_targets: 'Targets', nav_payment: 'Payment', nav_admin: 'Admin', nav_signout: 'Sign out', nav_about: 'About', nav_signin: 'Sign in',
    auth_signin: 'Sign in', auth_register: 'Create account', auth_email: 'Email', auth_password: 'Password',
    auth_pw_hint: 'At least 12 characters.', auth_wait: 'Please wait…',
    auth_need_account: 'Need an account? Register', auth_have_account: 'Have an account? Sign in',
    hero_badge: 'Authorized testing only',
    hero_title_1: 'Find the weak spots in your website', hero_title_2: 'before attackers do.',
    hero_p: 'BLACK SIGNAL VULN SCOPE runs safe, non-destructive security checks on sites you own and explains every finding with evidence and step-by-step fixes.',
    hero_cta: 'Sign in or create an account', hero_how: 'How it works',
    cap_tls_t: 'TLS & certificates', cap_tls_s: 'Validity, expiry, legacy protocols',
    cap_headers_t: 'Security headers', cap_headers_s: 'HSTS, CSP, frame & content-type',
    cap_dns_t: 'DNS & email', cap_dns_s: 'SPF, DMARC, CAA, DNSSEC',
    cap_panel_t: 'Exposure discovery', cap_panel_s: 'Leaked files, admin interfaces',
    card1_t: 'Prove ownership first', card1_p: 'You can only scan a domain after proving you control it with a DNS record or a file. No exceptions.',
    card2_t: 'Evidence, not guesses', card2_p: 'Each finding shows what was observed, its impact, how to fix it and how to verify the fix. Unconfirmed items are labelled as potential risks.',
    card3_t: 'Reports you can keep', card3_p: 'Download a PDF report and compare scans over time in your history.',
    checks_title: 'What we check',
    checks_1: 'TLS certificate validity and expiry', checks_2: 'HTTP security headers (HSTS, CSP, frame and content-type protection)',
    checks_3: 'Cookie flags', checks_4: 'Exposed files such as .env and .git',
    checks_5: 'DNS email protections (SPF, DMARC), CAA and DNSSEC', checks_6: 'CORS and mixed-content problems',
    checks_7: 'Passive discovery of exposed admin or management panels',
    about_title: 'About', about_p: "BLACK SIGNAL VULN SCOPE is a website security assessment tool. It performs passive, non-destructive checks of one host's home page and a few fixed paths, then explains the results in plain language.",
    about_how: 'How it works', about_step1: 'Create an account and add your website.',
    about_step2: 'Prove you control it with a DNS TXT record or a small text file.', about_step3: 'Start a scan and read the report.',
    about_not: 'What it does not do',
    about_not_p: 'It does not log in to your site, crawl it, test for injection, or try to exploit anything. A clean report does not mean a site is secure, and the score is only a rough guide.',
    contact_title: 'Contact', contact_not_set: 'A contact address has not been configured for this site yet.',
    contact_text: 'For support, security reports or privacy requests, email',
    privacy_title: 'Privacy Policy', privacy_updated: 'Last updated: December 2026',
    privacy_collect: 'What we collect', privacy_use: 'How we use it', privacy_where: 'Where it is stored',
    privacy_collect_1: 'Your email address and a hashed (Argon2id) password. We never store your password in readable form.',
    privacy_collect_2: 'The websites you add, scan results and reports.',
    privacy_collect_3: 'A session cookie that keeps you signed in. It is strictly necessary for the service.',
    privacy_collect_4: 'An audit log of sign-ins and scans, including your IP address, used for security and abuse prevention.',
    privacy_use_p: 'To run the service, protect it from abuse and show you your own history. We do not sell your data. Your scan data is visible only to your account.',
    privacy_where_p: 'On our hosting provider and managed database. Scanned sites receive requests from our servers during a scan.',
    privacy_ads: 'Advertising', privacy_ads_off: 'This site does not currently show advertising. If that changes, this policy will be updated first.',
    privacy_ads_on: 'This site shows ads served by Google AdSense. Google and its partners may use cookies to serve and measure ads. You can manage ad personalisation in your Google ad settings.',
    privacy_rights: 'Your rights', privacy_rights_p1: 'You can ask to access or delete your account and data',
    privacy_rights_p2: 'by emailing', privacy_rights_p3: 'through the contact page',
    terms_title: 'Terms of Service', terms_updated: 'Last updated: December 2026',
    terms_auth: 'Authorized use only',
    terms_auth_p: 'You may scan only websites you own or have explicit written permission to test. You are responsible for that authorization. Scanning anyone else\u2019s site is prohibited and may be illegal.',
    terms_accept: 'Acceptable use',
    terms_accept_p: 'Do not use the service to attack, overload or disrupt any system, to bypass the ownership check, or to scan internal or private networks. We may rate-limit, suspend or remove accounts that break these rules.',
    terms_guarantee: 'No guarantee',
    terms_guarantee_p: 'Results come from automated, limited checks and may contain errors or miss problems. The service is provided as is, without warranties, and a clean report is not proof that a site is secure. To the extent allowed by law, we are not liable for losses arising from its use.',
    terms_changes: 'Changes', terms_changes_p: 'We may update these terms. Continued use means you accept the updated terms.',
    footer_about: 'About', footer_contact: 'Contact', footer_privacy: 'Privacy Policy', footer_terms: 'Terms of Service',
    footer_rights: '© BLACK SIGNAL VULN SCOPE',
    dash_title: 'Dashboard', dash_scans: 'Scans', dash_sites: 'Sites assessed', dash_crit: 'Critical + High open',
    dash_latest: 'Findings in the latest scan of each site', dash_history: 'Scan history', dash_filtered: 'Sites with',
    dash_findings: 'findings', dash_none: 'No scans yet. Add a target to begin.', dash_loading: 'Loading…',
    tgt_title: 'Targets', tgt_addr: 'Website address', tgt_own: 'I own this site or have explicit written authorization to test it.',
    tgt_add: 'Add target', tgt_verified_by: 'Verified by', tgt_not_verified: 'Not verified',
    tgt_prove: 'Prove control of this domain using', tgt_one: 'one', tgt_of_these: 'of these methods, then press Verify.',
    tgt_opt1: 'Option 1: DNS TXT record', tgt_opt2: 'Option 2: a text file containing only this line',
    tgt_opt3: 'Option 3 (fastest): a meta tag on your home page',
    tgt_opt3_hint: 'Paste this into the <head> of your home page, then press Verify. Checked instantly \u2014 no DNS wait.',
    tgt_start_scan: 'Start scan', tgt_verify: 'Verify', tgt_remove: 'Remove', tgt_scanning: 'Scanning',
    tgt_scanning_note: 'This can take up to two minutes.', tgt_remove_confirm: 'Remove',
    hist_title: 'History', rpt_resolved: 'Resolved since the previous scan', find_new: 'New',
    find_autofix: 'Ready-to-paste fix by platform',
    find_chat_open: 'Ask about this finding', find_chat_title: 'AI security chat', find_chat_you: 'You',
    find_chat_placeholder: 'Ask a follow-up question…', find_chat_send: 'Send',
    admin_title: 'Admin', admin_users: 'Users', admin_targets: 'Targets', admin_scans: 'Scans',
    admin_scans_7d: 'Scans (7 days)', admin_by_status: 'Scans by status', admin_role_admin: 'Admin',
    admin_incidents: 'Uptime', admin_monitor_on: '24/7 monitoring is on.', admin_monitor_off: '24/7 monitoring is off (needs a long-lived process and is disabled by default on serverless hosts).',
    admin_no_incidents: 'No incidents recorded.', admin_incident_down: 'Down', admin_incident_up: 'Recovered',
    admin_payments: 'Payments', admin_pay_approve: 'Approve', admin_pay_reject: 'Reject',
    pay_title: 'Payment', pay_instructions: 'Send the amount by manual transfer to this number, then submit proof below:',
    pay_no_number: 'No receiving number is configured yet -- contact the site owner.',
    pay_phone: 'The number you sent from', pay_amount: 'Amount (EGP)', pay_screenshot: 'Transfer screenshot', pay_note: 'Note (optional)',
    pay_submit: 'Submit', pay_sent: 'Sent. An admin will review it shortly.', pay_need_screenshot: 'Attach a screenshot of the transfer',
    pay_history: 'Your submissions', pay_status_pending: 'Pending review', pay_status_approved: 'Approved', pay_status_rejected: 'Rejected',
    pay_choose_plan: 'Plan', pay_current_plan: 'Your plan: {plan}', pay_expires: 'expires',
    pay_plan_free: 'Free', pay_plan_pro: 'Pro', pay_plan_advanced: 'Advanced', pay_plan_business: 'Business',
    tgt_plan_usage: '{plan} plan -- {used}/{limit} targets used', tgt_upgrade: 'Need more? Upgrade',
    rpt_download: 'Download PDF', rpt_scanning: 'Scanning', rpt_loading: 'Loading…',
    rpt_summary_1: 'confirmed,', rpt_summary_2: 'potential. The score is a rough heuristic. These are passive checks of the home page and a few fixed paths, so a clean result does not prove a site is secure.',
    rpt_failed: 'Scan failed:',
    find_confirmed: 'Confirmed', find_potential: 'Potential risk', find_evidence: 'Evidence', find_impact: 'Potential impact',
    find_why: 'Why it matters', find_remediation: 'Remediation', find_example: 'Secure example', find_verify: 'Verify the fix',
    find_explain: 'Explain in plain language', find_ai: 'AI explanation', find_builtin: 'Built-in explanation (AI not configured or unavailable)',
  },
  ar: {
    tagline: 'اكتشف. حلّل. أمّن.', scanOnly: 'افحص فقط المواقع التي تملكها أو لديك تصريح صريح بفحصها.',
    nav_dashboard: 'لوحة التحكم', nav_targets: 'الأهداف', nav_payment: 'الدفع', nav_admin: 'الإدارة', nav_signout: 'تسجيل الخروج', nav_about: 'من نحن', nav_signin: 'تسجيل الدخول',
    auth_signin: 'تسجيل الدخول', auth_register: 'إنشاء حساب', auth_email: 'البريد الإلكتروني', auth_password: 'كلمة المرور',
    auth_pw_hint: '12 حرفًا على الأقل.', auth_wait: 'جارٍ المعالجة…',
    auth_need_account: 'ليس لديك حساب؟ سجّل', auth_have_account: 'لديك حساب؟ سجّل الدخول',
    hero_badge: 'فحص مصرّح به فقط',
    hero_title_1: 'اكتشف نقاط الضعف في موقعك', hero_title_2: 'قبل أن يكتشفها المهاجمون.',
    hero_p: 'يقوم BLACK SIGNAL VULN SCOPE بفحوصات أمنية آمنة غير مدمّرة للمواقع التي تملكها، ويشرح كل ثغرة بالدليل وخطوات الإصلاح.',
    hero_cta: 'سجّل الدخول أو أنشئ حسابًا', hero_how: 'كيف يعمل',
    cap_tls_t: 'شهادات TLS', cap_tls_s: 'الصلاحية وتاريخ الانتهاء والبروتوكولات القديمة',
    cap_headers_t: 'ترويسات الأمان', cap_headers_s: 'HSTS وCSP وحماية الإطارات والمحتوى',
    cap_dns_t: 'DNS والبريد', cap_dns_s: 'SPF وDMARC وCAA وDNSSEC',
    cap_panel_t: 'اكتشاف التسريبات', cap_panel_s: 'ملفات مسرّبة وواجهات إدارة',
    card1_t: 'إثبات الملكية أولاً', card1_p: 'لا يمكنك فحص نطاق إلا بعد إثبات تحكمك فيه عبر سجل DNS أو ملف. بدون استثناءات.',
    card2_t: 'دليل، لا تخمين', card2_p: 'كل ثغرة تعرض ما تمت ملاحظته وأثرها وطريقة إصلاحها والتحقق من الإصلاح. العناصر غير المؤكدة تُصنَّف كمخاطر محتملة.',
    card3_t: 'تقارير تحتفظ بها', card3_p: 'حمّل تقرير PDF وقارن الفحوصات عبر الزمن في سجلك.',
    checks_title: 'ماذا نفحص',
    checks_1: 'صلاحية شهادة TLS وتاريخ انتهائها', checks_2: 'ترويسات أمان HTTP (HSTS وCSP وحماية الإطارات والمحتوى)',
    checks_3: 'إعدادات الكوكيز', checks_4: 'الملفات المكشوفة مثل .env و.git',
    checks_5: 'حماية البريد عبر DNS (SPF وDMARC) وCAA وDNSSEC', checks_6: 'مشاكل CORS والمحتوى المختلط',
    checks_7: 'اكتشاف سلبي لواجهات الإدارة المكشوفة للعامة',
    about_title: 'من نحن', about_p: 'BLACK SIGNAL VULN SCOPE أداة لتقييم أمان المواقع. تُجري فحوصًا سلبية غير مدمّرة للصفحة الرئيسية وبعض المسارات الثابتة، ثم تشرح النتائج بلغة واضحة.',
    about_how: 'كيف يعمل', about_step1: 'أنشئ حسابًا وأضف موقعك.',
    about_step2: 'أثبت تحكمك فيه بسجل DNS TXT أو ملف نصي صغير.', about_step3: 'ابدأ الفحص واقرأ التقرير.',
    about_not: 'ما لا يفعله',
    about_not_p: 'لا يسجّل الدخول لموقعك، ولا يزحف عليه، ولا يختبر الحقن، ولا يحاول استغلال أي شيء. تقرير نظيف لا يعني أن الموقع آمن، والدرجة مجرد مؤشر تقريبي.',
    contact_title: 'تواصل معنا', contact_not_set: 'لم يتم إعداد بريد تواصل لهذا الموقع بعد.',
    contact_text: 'للدعم أو تقارير الأمان أو طلبات الخصوصية، راسلنا على',
    privacy_title: 'سياسة الخصوصية', privacy_updated: 'آخر تحديث: ديسمبر 2026',
    privacy_collect: 'ما الذي نجمعه', privacy_use: 'كيف نستخدمه', privacy_where: 'أين يُخزَّن',
    privacy_collect_1: 'بريدك الإلكتروني وكلمة مرور مُشفَّرة (Argon2id). لا نخزّن كلمة المرور أبدًا بصيغة قابلة للقراءة.',
    privacy_collect_2: 'المواقع التي تضيفها، ونتائج الفحوصات والتقارير.',
    privacy_collect_3: 'كوكي جلسة يبقيك مسجَّل الدخول. وهو ضروري لعمل الخدمة.',
    privacy_collect_4: 'سجل تدقيق لعمليات تسجيل الدخول والفحوصات، يتضمن عنوان IP الخاص بك، يُستخدم للأمان ومنع إساءة الاستخدام.',
    privacy_use_p: 'لتشغيل الخدمة وحمايتها من إساءة الاستخدام وعرض سجلك الخاص لك. نحن لا نبيع بياناتك. بيانات فحوصاتك مرئية فقط لحسابك.',
    privacy_where_p: 'لدى مزوّد الاستضافة وقاعدة البيانات المُدارة لدينا. المواقع التي يتم فحصها تتلقى طلبات من خوادمنا أثناء الفحص.',
    privacy_ads: 'الإعلانات', privacy_ads_off: 'لا يعرض هذا الموقع إعلانات حاليًا. إذا تغيّر ذلك، سيتم تحديث هذه السياسة أولًا.',
    privacy_ads_on: 'يعرض هذا الموقع إعلانات من Google AdSense. قد تستخدم Google وشركاؤها ملفات تعريف الارتباط لعرض الإعلانات وقياسها. يمكنك إدارة تخصيص الإعلانات من إعدادات إعلانات Google.',
    privacy_rights: 'حقوقك', privacy_rights_p1: 'يمكنك طلب الوصول إلى حسابك وبياناتك أو حذفها',
    privacy_rights_p2: 'عبر مراسلتنا على', privacy_rights_p3: 'عبر صفحة التواصل',
    terms_title: 'شروط الاستخدام', terms_updated: 'آخر تحديث: ديسمبر 2026',
    terms_auth: 'الاستخدام المصرّح به فقط',
    terms_auth_p: 'يمكنك فحص المواقع التي تملكها فقط أو التي لديك تصريح كتابي صريح لاختبارها. أنت مسؤول عن هذا التصريح. فحص موقع شخص آخر ممنوع وقد يكون مخالفًا للقانون.',
    terms_accept: 'الاستخدام المقبول',
    terms_accept_p: 'لا تستخدم الخدمة لمهاجمة أو إرهاق أو تعطيل أي نظام، أو لتجاوز التحقق من الملكية، أو لفحص شبكات داخلية أو خاصة. قد نحدّ من الطلبات أو نوقف أو نحذف الحسابات المخالفة.',
    terms_guarantee: 'بدون ضمان',
    terms_guarantee_p: 'النتائج تأتي من فحوصات آلية محدودة وقد تحتوي أخطاء أو تفوت مشاكل. تُقدَّم الخدمة كما هي دون ضمانات، وتقرير نظيف ليس دليلًا على أن الموقع آمن. وبالقدر الذي يسمح به القانون، لا نتحمل مسؤولية الخسائر الناتجة عن استخدامها.',
    terms_changes: 'التغييرات', terms_changes_p: 'قد نحدّث هذه الشروط. استمرارك في الاستخدام يعني موافقتك على الشروط المحدّثة.',
    footer_about: 'من نحن', footer_contact: 'تواصل معنا', footer_privacy: 'سياسة الخصوصية', footer_terms: 'شروط الاستخدام',
    footer_rights: '© BLACK SIGNAL VULN SCOPE',
    dash_title: 'لوحة التحكم', dash_scans: 'الفحوصات', dash_sites: 'المواقع المقيَّمة', dash_crit: 'حرجة وعالية مفتوحة',
    dash_latest: 'نتائج آخر فحص لكل موقع', dash_history: 'سجل الفحوصات', dash_filtered: 'مواقع بها',
    dash_findings: 'نتائج', dash_none: 'لا توجد فحوصات بعد. أضف هدفًا للبدء.', dash_loading: 'جارٍ التحميل…',
    tgt_title: 'الأهداف', tgt_addr: 'عنوان الموقع', tgt_own: 'أملك هذا الموقع أو لديّ تصريح كتابي صريح لاختباره.',
    tgt_add: 'إضافة هدف', tgt_verified_by: 'تم التحقق عبر', tgt_not_verified: 'غير مُتحقَّق منه',
    tgt_prove: 'أثبت تحكمك في هذا النطاق باستخدام', tgt_one: 'واحدة', tgt_of_these: 'من هذه الطرق، ثم اضغط تحقق.',
    tgt_opt1: 'الخيار الأول: سجل DNS TXT', tgt_opt2: 'الخيار الثاني: ملف نصي يحتوي هذا السطر فقط',
    tgt_opt3: 'الخيار الثالث (الأسرع): وسم meta في صفحتك الرئيسية',
    tgt_opt3_hint: 'الصق هذا داخل <head> صفحتك الرئيسية، ثم اضغط تحقق. يتم التحقق فورًا من غير انتظار DNS.',
    tgt_start_scan: 'بدء الفحص', tgt_verify: 'تحقق', tgt_remove: 'حذف', tgt_scanning: 'جارٍ فحص',
    tgt_scanning_note: 'قد يستغرق هذا حتى دقيقتين.', tgt_remove_confirm: 'حذف',
    hist_title: 'السجل الزمني', rpt_resolved: 'تم إصلاحه منذ الفحص السابق', find_new: 'جديد',
    find_autofix: 'إصلاح جاهز للّصق حسب المنصة',
    find_chat_open: 'اسأل عن هذه النتيجة', find_chat_title: 'محادثة أمان بالذكاء الاصطناعي', find_chat_you: 'أنت',
    find_chat_placeholder: 'اكتب سؤالك هنا…', find_chat_send: 'إرسال',
    admin_title: 'الإدارة', admin_users: 'المستخدمون', admin_targets: 'الأهداف', admin_scans: 'الفحوصات',
    admin_scans_7d: 'فحوصات (٧ أيام)', admin_by_status: 'الفحوصات حسب الحالة', admin_role_admin: 'مسؤول',
    admin_incidents: 'مراقبة الموقع', admin_monitor_on: 'المراقبة على مدار ٢٤ ساعة مفعّلة.', admin_monitor_off: 'المراقبة على مدار ٢٤ ساعة غير مفعّلة (تحتاج عملية تعمل باستمرار، ومعطّلة افتراضيًا على الاستضافة اللحظية).',
    admin_no_incidents: 'لا توجد حوادث مسجّلة.', admin_incident_down: 'توقف', admin_incident_up: 'عاد للعمل',
    admin_payments: 'المدفوعات', admin_pay_approve: 'قبول', admin_pay_reject: 'رفض',
    pay_title: 'الدفع', pay_instructions: 'حوّل المبلغ يدويًا على الرقم ده، وبعدين ابعت إثبات التحويل تحت:',
    pay_no_number: 'لسه مفيش رقم استقبال متظبط -- تواصل مع صاحب الموقع.',
    pay_phone: 'الرقم اللي حوّلت منه', pay_amount: 'المبلغ (جنيه)', pay_screenshot: 'صورة التحويل', pay_note: 'ملاحظة (اختياري)',
    pay_submit: 'إرسال', pay_sent: 'اتبعت. الأدمن هيراجعه قريب.', pay_need_screenshot: 'ارفق صورة إثبات التحويل',
    pay_history: 'طلباتك', pay_status_pending: 'قيد المراجعة', pay_status_approved: 'مقبول', pay_status_rejected: 'مرفوض',
    pay_choose_plan: 'الباقة', pay_current_plan: 'باقتك: {plan}', pay_expires: 'تنتهي',
    pay_plan_free: 'مجانية', pay_plan_pro: 'برو', pay_plan_advanced: 'متقدمة', pay_plan_business: 'أعمال',
    tgt_plan_usage: 'باقة {plan} -- مستخدم {used}/{limit} من الأهداف', tgt_upgrade: 'محتاج أكتر؟ رقّي الباقة',
    rpt_download: 'تحميل PDF', rpt_scanning: 'جارٍ فحص', rpt_loading: 'جارٍ التحميل…',
    rpt_summary_1: 'مؤكدة،', rpt_summary_2: 'محتملة. الدرجة مجرد تقدير تقريبي. هذه فحوصات سلبية للصفحة الرئيسية وبعض المسارات الثابتة، فنتيجة نظيفة لا تثبت أن الموقع آمن.',
    rpt_failed: 'فشل الفحص:',
    find_confirmed: 'مؤكدة', find_potential: 'خطر محتمل', find_evidence: 'الدليل', find_impact: 'الأثر المحتمل',
    find_why: 'لماذا يهم', find_remediation: 'الإصلاح', find_example: 'مثال آمن', find_verify: 'التحقق من الإصلاح',
    find_explain: 'اشرح بلغة بسيطة', find_ai: 'شرح بالذكاء الاصطناعي', find_builtin: 'شرح مدمج (الذكاء الاصطناعي غير مُفعَّل أو غير متاح)',
  },
};

const LangCtx = createContext<{ lang: Lang; setLang: (l: Lang) => void; t: (k: string) => string }>({ lang: 'en', setLang: () => {}, t: (k) => k });

export function LangProvider({ children }: { children: React.ReactNode }) {
  const [lang, setLangState] = useState<Lang>(() => {
    try {
      const saved = localStorage.getItem('bs_lang');
      if (saved === 'en' || saved === 'ar') return saved;
    } catch { /* private browsing or no DOM (SSR/tests) */ }
    try {
      return navigator.language?.toLowerCase().startsWith('ar') ? 'ar' : 'en';
    } catch { /* no DOM (SSR/tests) */ }
    return 'en';
  });
  useEffect(() => {
    try {
      document.documentElement.lang = lang;
      document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
    } catch { /* no DOM */ }
    try { localStorage.setItem('bs_lang', lang); } catch { /* private browsing or no DOM */ }
  }, [lang]);
  const setLang = (l: Lang) => setLangState(l);
  const t = useMemo(() => (k: string) => DICT[lang][k] ?? DICT.en[k] ?? k, [lang]);
  return <LangCtx.Provider value={{ lang, setLang, t }}>{children}</LangCtx.Provider>;
}
export const useLang = () => useContext(LangCtx);
export const LangToggle = () => {
  const { lang, setLang } = useLang();
  return (
    <button type="button" className="lang-toggle" onClick={() => setLang(lang === 'ar' ? 'en' : 'ar')} aria-label="Switch language / تبديل اللغة">
      {lang === 'ar' ? 'EN' : 'عربي'}
    </button>
  );
};
