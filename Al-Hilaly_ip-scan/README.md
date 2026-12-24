# Al-Hilaly_ip-scan

أداة بواجهة رسومية لاكتشاف الأجهزة والكاميرات على الشبكة المحلية عبر منفذ الإيثرنت في Windows.
A Windows GUI tool that discovers devices and IP cameras on the local network through the Ethernet port.

## الميزة الإضافية: Ping / Extra feature: Ping
أُضيف عمود **Ping** بجانب كل عنوان IP لمعرفة هل الجهاز يرد وكم زمن الرد، ويعمل في الخلفية بخيوط مستقلة **دون التأثير على سرعة الفحص**. انقر مرتين على الخانة لفتح Ping مستمر.

A **Ping** column next to every IP shows whether the device replies and its latency. It runs on its own background threads, so it **does not slow the scan**. Double-click the cell for a continuous ping window.

## المتطلبات / Requirements
Windows و Python 3.9+. لا مكتبات إضافية ولا Npcap. No extra packages, no Npcap.

## التشغيل / Run
انقر مرتين على `Al-Hilaly_ip-scan.pyw` (يُفضّل «تشغيل كمسؤول»).
Double-click `Al-Hilaly_ip-scan.pyw` (Run as administrator recommended).

## المميزات / Features
- اختيار منفذ الإيثرنت والشبكة تلقائياً.
- فحص ARP مع عرض النتائج فور ظهورها، وزر إيقاف.
- مدى مخصص (الخانتان الأوليان ثم الثالثة والرابعة).
- بحث الكاميرات والمسجلات عبر ONVIF و SADP.
- فلترة، نسخ IP، تصدير CSV، واختصار على سطح المكتب.

## ملاحظات / Notes
- اختُبرت بالمحاكاة وتحتاج تجربة على أجهزة حقيقية. Tested with simulation only.
- استخدمها فقط على شبكة تملكها أو لديك إذن بفحصها. Use only on networks you own or are allowed to scan.
