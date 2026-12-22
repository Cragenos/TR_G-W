const SEVERITY_LABELS = {
  info: 'Informacja',
  notice: 'Uwaga',
  warning: 'Ostrzeżenie',
  critical: 'Krytyczne',
};

/**
 * Ordered explanation dictionary - first matching rule wins.
 * A rule matches when its `groups` intersect the event's rule groups and/or
 * its `pattern` matches the rule name + message. Both present = AND.
 * @type {Array<{groups?: string[], pattern?: RegExp, headline: string, detail: string, confidence: 'certain'|'likely'}>}
 */
/** @type {Array<{groups?: string[], pattern?: RegExp, headline: string, detail: string, confidence?: string, advice?: string, adviceEn?: string, headlineEn?: string, detailEn?: string}>} */
const EXPLANATION_RULES = [
  {
    groups: ['authentication_failures'],
    headline: 'Wiele nieudanych logowań',
    detail: 'Powtarzające się nieudane logowania - typowy sygnał ataku zgadywania hasła (brute force).',
    advice: 'Zablokuj adres źródłowy po serii prób, sprawdź atakowane konta i włącz MFA.',
    confidence: 'certain',
  },
  {
    groups: ['authentication_failed'],
    headline: 'Nieudana próba logowania',
    detail: 'Ktoś próbował się zalogować, ale próba została odrzucona - np. błędne hasło. Jeśli powtarza się to często z jednego adresu, może to być próba włamania.',
    advice: 'Jeśli powtarza się z jednego adresu, zablokuj go; upewnij się, że hasła są mocne.',
    confidence: 'certain',
  },
  {
    groups: ['authentication_success'],
    headline: 'Udane logowanie',
    detail: 'Ktoś zalogował się poprawnie. Jeśli to nie Ty lub nie znasz użytkownika, warto sprawdzić.',
    advice: 'Upewnij się, że to Ty lub znana usługa - jeśli nie, zmień hasło i wyloguj inne sesje.',
    confidence: 'certain',
  },
  {
    groups: ['sca'],
    headline: 'Kontrola zgodności konfiguracji (SCA)',
    detail: 'Automatyczny skaner sprawdził ustawienia systemu pod kątem dobrych praktyk bezpieczeństwa (np. benchmark CIS). Szczegóły wyniku poniżej.',
    confidence: 'certain',
  },
  {
    groups: ['rootcheck'],
    headline: 'Podejrzana zmiana w systemie (rootcheck)',
    detail: 'Wazuh sprawdził system pod kątem śladów włamania: ukryte pliki, podejrzane procesy, zmiany w kluczowych plikach.',
    advice: 'Zweryfikuj wskazane pliki i procesy, porównaj z oczekiwanym stanem hosta i przeskanuj go.',
    confidence: 'certain',
  },
  {
    groups: ['vulnerability-detector'],
    headline: 'Wykryto podatność w oprogramowaniu',
    detail: 'Skaner znalazł podatne oprogramowanie na maszynie - warto zaktualizować.',
    advice: 'Zaplanuj aktualizację podatnego oprogramowania.',
    confidence: 'certain',
  },
  {
    pattern: /\bfailed password\b/i,
    headline: 'Nieudane logowanie hasłem',
    detail: 'Serwer odrzucił próbę logowania - ktoś podał złe hasło lub nieznanego użytkownika.',
    advice: 'Jeśli powtarza się z jednego adresu, zablokuj go; upewnij się, że hasła są mocne.',
    confidence: 'likely',
  },
  {
    pattern: /\baccepted password\b/i,
    headline: 'Udane logowanie hasłem',
    detail: 'Ktoś zalogował się poprawnie przez hasło.',
    advice: 'Upewnij się, że to Ty lub znana usługa - jeśli nie, zmień hasło i wyloguj inne sesje.',
    confidence: 'likely',
  },
  {
    pattern: /\binvalid user\b/i,
    headline: 'Próba logowania nieznanym użytkownikiem',
    detail: 'Ktoś użył nazwy użytkownika, która nie istnieje - częsty element skanowania lub ataku.',
    advice: 'To często skanowanie - rozważ blokadę źródła i sprawdź inne próby z tego adresu.',
    confidence: 'likely',
  },
  {
    pattern: /connection refused/i,
    headline: 'Połączenie odrzucone',
    detail: 'Próba połączenia została odrzucona - usługa nie działa na tym porcie albo blokuje źródło.',
    confidence: 'likely',
  },
  {
    pattern: /timed? ?out/i,
    headline: 'Przekroczono czas operacji',
    detail: 'Operacja trwała zbyt długo i została przerwana - zwykle problem sieci lub obciążenia.',
    confidence: 'likely',
  },
  {
    pattern: /(access|permission) denied/i,
    headline: 'Odmowa dostępu',
    detail: 'System odmówił dostępu do jakiegoś zasobu.',
    advice: 'Sprawdź, kto i do czego próbował uzyskać dostęp; powtarzające się odmowy mogą być atakiem.',
    confidence: 'likely',
  },
  {
    pattern: /Windows Workstation Logon Success/i,
    headline: 'Udane logowanie do Windows',
    detail: 'Ktoś zalogował się na komputerze z Windows.',
    confidence: 'certain',
  },
  {
    pattern: /Service startup type was changed/i,
    headline: 'Zmieniono typ uruchamiania usługi',
    detail: 'Konfiguracja usługi Windows została zmieniona - robić to może administrator, ale też złośliwe oprogramowanie.',
    advice: 'Sprawdź, kto i po co zmienił usługę - instalatory tak robią, ale złośliwe oprogramowanie też.',
    confidence: 'likely',
  },
  {
    pattern: /Software protection service scheduled successfully/i,
    headline: 'Zaplanowano zadanie ochrony oprogramowania',
    detail: 'Usługa ochrony licencji/oprogramowania Windows wykonała rutynową czynność.',
    confidence: 'likely',
  },
  {
    pattern: /Non service account logged off/i,
    headline: 'Wylogowanie użytkownika',
    detail: 'Konto użytkownika zostało wylogowane z Windows.',
    confidence: 'certain',
  },
  {
    pattern: /Windows System error event/i,
    headline: 'Błąd systemu Windows',
    detail: 'System Windows zgłosił błąd - szczegóły w rozwinięciu wpisu.',
    confidence: 'certain',
  },
  {
    pattern: /Special privileges assigned to new logon/i,
    headline: 'Nadano uprawnienia przy logowaniu',
    detail: 'Przy logowaniu proces dostał specjalne uprawnienia systemowe - standardowe dla usług, podejrzane w nietypowym kontekście.',
    confidence: 'likely',
  },
  {
    pattern: /New Windows Service Created/i,
    headline: 'Utworzono nową usługę Windows',
    detail: 'W systemie powstała nowa usługa - często robią to instalatory, bywa też metodą utrzymania złośliwego oprogramowania.',
    advice: 'Sprawdź, kto utworzył usługę i skąd pochodzi jej plik wykonywalny.',
    confidence: 'likely',
  },
  {
    groups: ['windows_security'],
    headline: 'Zdarzenie bezpieczeństwa Windows',
    detail: 'Windows zapisał zdarzenie związane z bezpieczeństwem (logowanie, uprawnienia, usługi).',
    confidence: 'certain',
  },
  {
    groups: ['windows_application'],
    headline: 'Zdarzenie aplikacji Windows',
    detail: 'Windows zgłosił zdarzenie z dziennika aplikacji.',
    confidence: 'certain',
  },
  {
    groups: ['windows_system'],
    headline: 'Zdarzenie systemu Windows',
    detail: 'Windows zgłosił zdarzenie z dziennika systemowego (np. zmiana usługi).',
    confidence: 'certain',
  },
  {
    groups: ['windows'],
    headline: 'Zdarzenie z komputera Windows',
    detail: 'Zdarzenie pochodzi z monitoringu Windows.',
    confidence: 'certain',
  },
  {
    groups: ['ossec'],
    headline: 'Zdarzenie wewnętrzne Wazuh',
    detail: 'Wewnętrzne zdarzenie systemu Wazuh - zwykle dotyczy działania samego monitoringu.',
    confidence: 'certain',
  },
  {
    groups: ['web_access'],
    headline: 'Żądanie HTTP do serwera WWW',
    detail: 'Ktoś (albo program) wykonał żądanie do serwera WWW. Kod odpowiedzi mówi, jak poszło: 2xx/3xx = sukces, 4xx = błąd po stronie klienta (np. brak strony albo nieudane logowanie), 5xx = błąd serwera.',
    confidence: 'certain',
  },
  {
    pattern: /%LINK-\d-UPDOWN|%LINEPROTO-\d-UPDOWN/,
    headline: 'Zmiana stanu interfejsu sieciowego',
    detail: 'Przełącznik lub router zgłosił, że port sieciowy został podłączony lub odłączony. Jeśli to nie planowana zmiana, sprawdź, który port i co jest do niego podłączone.',
    confidence: 'certain',
  },
  {
    pattern: /%ASA-\d-\d+/,
    headline: 'Zdarzenie zapory Cisco ASA',
    detail: 'Zapora Cisco ASA zarejestrowała ruch. Sprawdź w treści akcję (deny/permit) oraz adres źródłowy i docelowy - powtarzające się "deny" z jednego adresu mogą być skanowaniem.',
    confidence: 'certain',
  },
  {
    pattern: /\[UFW (?:BLOCK|ALLOW)\]|\[IPTABLES/,
    headline: 'Zapora hosta zablokowała połączenie',
    detail: 'Lokalna zapora systemu (iptables/UFW) odrzuciła albo przepuściła połączenie. Adresy SRC/DST i port DPT są w treści. Częste blokady z jednego adresu mogą być atakiem.',
    confidence: 'certain',
  },
  {
    groups: ['firewall'],
    headline: 'Zdarzenie zapory sieciowej',
    detail: 'Zapora (np. Stormshield) zarejestrowała połączenie sieciowe. Sprawdź adres źródłowy i docelowy oraz akcję: "block" oznacza odrzucenie, "pass" przepuszczenie. Powtarzające się blokady z jednego adresu mogą być skanowaniem portów.',
    confidence: 'certain',
  },
  {
    pattern: /\[admin login\]/i,
    headline: 'Logowanie do panelu urządzenia',
    detail: 'Ktoś zalogował się do panelu administracyjnego urządzenia (często router lub przełącznik, np. Netgear). Jeśli to nie Ty, zmień hasło i sprawdź adres źródłowy z treści.',
    confidence: 'certain',
  },
  {
    pattern: /\[login failed\]|login failure|failed to log ?in/i,
    headline: 'Nieudane logowanie do urządzenia',
    detail: 'Ktoś podał złe dane do panelu urządzenia (router lub przełącznik). Powtarzające się próby z jednego adresu to typowy atak zgadywania hasła.',
    confidence: 'certain',
  },
  {
    pattern: /\[dhcp ip:/i,
    headline: 'Urządzenie dostało adres DHCP',
    detail: 'Router przydzielił adres IP urządzeniu w sieci lokalnej. To zwykle informacja porządkowa - sprawdź tylko, czy adres i urządzenie są znane.',
    confidence: 'certain',
  },
  {
    pattern: /\[(?:lan|wan) access from remote\]/i,
    headline: 'Zdalny dostęp do urządzenia',
    detail: 'Połączenie z zewnątrz (lub przekierowanie portu) do urządzenia w sieci. Jeśli nie konfigurowałeś przekierowań, sprawdź adres źródłowy i docelowy port.',
    confidence: 'certain',
  },
  {
    pattern: /\bhaproxy\b/i,
    headline: 'Zdarzenie load balancera HAProxy',
    detail: 'HAProxy zapisał obsłużone połączenie. W treści są adres klienta, serwer docelowy, kod odpowiedzi i czasy. Kody 5xx oznaczają problem backendu; powtarzające się 4xx z jednego adresu mogą być skanowaniem.',
    confidence: 'certain',
  },
  {
    groups: ['suricata'],
    headline: 'Alert analizatora Suricata',
    detail: 'Suricata wykrył ruch sieciowy pasujący do reguły IDS. Sprawdź sygnaturę, adres źródłowy i docelowy - alerty z jednego adresu w krótkim czasie mogą być skanowaniem lub atakiem.',
    advice: 'Zweryfikuj adres źródłowy alertu i powiązane połączenia; przy powtórzeniach zablokuj źródło.',
    confidence: 'certain',
  },
  {
    groups: ['k8s-audit'],
    headline: 'Zdarzenie audytu Kubernetes',
    detail: 'Ktoś (użytkownik lub usługa) wykonał akcję na klastrze Kubernetes. Sprawdź użytkownika, zasób i kod odpowiedzi - operacje administracyjne spoza znanych kont warto zweryfikować.',
    confidence: 'certain',
  },
  {
    groups: ['cloudtrail'],
    headline: 'Zdarzenie AWS CloudTrail',
    detail: 'Wywołanie API w chmurze AWS. Sprawdź konto/użytkownika, region i ewentualny błąd - nietypowe konta albo serie błędów AccessDenied mogą być próbą dostępu.',
    confidence: 'certain',
  },
  {
    groups: ['zeek'],
    headline: 'Zdarzenie analizatora Zeek',
    detail: 'Zeek zapisał obserwowane połączenie sieciowe (adres źródłowy, docelowy, protokół, usługa). Przydatne do korelacji z alertami Wazuh/Suricata.',
    confidence: 'certain',
  },
  {
    groups: ['envoy'],
    headline: 'Żądanie do proxy Envoy',
    detail: 'Envoy obsłużył żądanie HTTP. Kod odpowiedzi mówi, jak poszło (5xx = błąd usługi za proxy), a flagi odpowiedzi (np. UF, UH) wskazują przyczyny problemów z upstreamem.',
    confidence: 'certain',
  },
  {
    groups: ['apache'],
    headline: 'Błąd serwera Apache',
    detail: 'Serwer Apache zgłosił błąd lub ostrzeżenie (poziom w treści). Adres klienta i pid są w faktach; powtarzające się błędy z jednego adresu mogą być atakiem.',
    confidence: 'certain',
  },
  {
    pattern: /loaded plugin/i,
    headline: 'Załadowano wtyczkę Graylog',
    detail: 'Graylog uruchomił jedną ze swoich wtyczek (integracje, wsparcie wyszukiwarki, chmura...). Informacja porządkowa przy starcie - sprawdź listę tylko, jeśli spodziewałeś się innych wtyczek.',
    confidence: 'certain',
  },
  {
    pattern: /connected to mon?go ?db/i,
    headline: 'Połączono z bazą MongoDB',
    detail: 'Graylog połączył się z bazą konfiguracji. Wersja bazy jest w treści - warto ją mieć zgodną z wymaganiami Grayloga.',
    confidence: 'certain',
  },
  {
    pattern: /connected to \(elastic\/open\)?search|search version/i,
    headline: 'Połączono z wyszukiwarką',
    detail: 'Graylog połączył się z silnikiem wyszukiwania (Elasticsearch/OpenSearch). Wersja jest w treści - niezgodna wersja może blokować start.',
    confidence: 'certain',
  },
  {
    pattern: /message journal is enabled/i,
    headline: 'Dziennik wiadomości włączony',
    detail: 'Graylog buforuje wiadomości na dysku (journal), więc nie traci ich przy restarcie. Informacja porządkowa.',
    confidence: 'certain',
  },
  {
    pattern: /running \d+ migrations?/i,
    headline: 'Aktualizacja struktury bazy Graylog',
    detail: 'Graylog aktualizuje schemat bazy przy starcie (migracje). Zwykle trwa chwilę; błąd w tej fazie blokuje start - szczegóły byłyby w kolejnych liniach.',
    confidence: 'certain',
  },
  {
    pattern: /waiting for server to become available/i,
    headline: 'Oczekiwanie na dostępność serwera',
    detail: 'Graylog czeka, aż zależny serwis (np. wyszukiwarka) będzie gotowy. Jeśli to trwa długo, sprawdź stan tego serwera.',
    confidence: 'certain',
  },
  {
    pattern: /starting \[.*\] periodical/i,
    headline: 'Uruchomiono zadanie cykliczne',
    detail: 'Wątek w tle Grayloga rozpoczął cykliczną pracę (np. czyszczenie stanów). Informacja porządkowa.',
    confidence: 'certain',
  },
  {
    pattern: /indexer hosts are set in configuration/i,
    headline: 'Konfiguracja adresów wyszukiwarki',
    detail: 'Graylog korzysta z adresów wyszukiwarki podanych w konfiguracji. Informacja porządkowa.',
    confidence: 'certain',
  },
];

const SEVERITY_LABELS_EN = {
  info: 'Info',
  notice: 'Notice',
  warning: 'Warning',
  critical: 'Critical',
};

const RULE_TRANSLATIONS_EN = {
  'Wiele nieudanych logowań': { headline: 'Many failed logins', detail: 'Repeated failed logins - a typical sign of a password guessing attack (brute force).', advice: 'Block the source address after a burst of attempts, check the targeted accounts and enable MFA.' },
  'Nieudana próba logowania': { headline: 'Failed login attempt', detail: 'Someone tried to log in but the attempt was rejected - e.g. a wrong password. If this repeats from one address, it may be a break-in attempt.', advice: 'If it repeats from one address, block it; make sure the passwords are strong.' },
  'Udane logowanie': { headline: 'Successful login', detail: 'Someone logged in successfully. If this was not you or you do not know the user, it is worth checking.', advice: 'Make sure it was you or a known service - if not, change the password and sign out other sessions.' },
  'Kontrola zgodności konfiguracji (SCA)': { headline: 'Configuration compliance check (SCA)', detail: 'An automatic scanner checked system settings against security best practices (e.g. the CIS benchmark). Results below.' },
  'Podejrzana zmiana w systemie (rootcheck)': { headline: 'Suspicious system change (rootcheck)', detail: 'Wazuh checked the system for signs of compromise: hidden files, suspicious processes, changes to key files.', advice: 'Verify the listed files and processes, compare with the expected host state and scan it.' },
  'Wykryto podatność w oprogramowaniu': { headline: 'Vulnerable software detected', detail: 'The scanner found vulnerable software on this machine - updating is recommended.', advice: 'Schedule an update of the vulnerable software.' },
  'Nieudane logowanie hasłem': { headline: 'Failed password login', detail: 'The server rejected a login - someone supplied a wrong password or an unknown user.', advice: 'If it repeats from one address, block it; make sure the passwords are strong.' },
  'Udane logowanie hasłem': { headline: 'Successful password login', detail: 'Someone logged in successfully with a password.', advice: 'Make sure it was you or a known service - if not, change the password and sign out other sessions.' },
  'Próba logowania nieznanym użytkownikiem': { headline: 'Login attempt with an unknown user', detail: 'Someone used a username that does not exist - a common part of scanning or attacks.', advice: 'Often scanning - consider blocking the source and check for other attempts from that address.' },
  'Połączenie odrzucone': { headline: 'Connection refused', detail: 'A connection attempt was refused - the service is not listening on that port or blocks the source.' },
  'Przekroczono czas operacji': { headline: 'Operation timed out', detail: 'The operation took too long and was aborted - usually a network or load problem.' },
  'Odmowa dostępu': { headline: 'Access denied', detail: 'The system denied access to some resource.', advice: 'Check who tried to access what; repeated denials may be an attack.' },
  'Udane logowanie do Windows': { headline: 'Successful Windows logon', detail: 'Someone logged on to a Windows computer.' },
  'Zmieniono typ uruchamiania usługi': { headline: 'Service startup type was changed', detail: 'A Windows service configuration was changed - an administrator may do this, but so can malware.', advice: 'Check who changed the service and why - installers do this, but so does malware.' },
  'Zaplanowano zadanie ochrony oprogramowania': { headline: 'Software protection task scheduled', detail: 'The Windows software protection service performed a routine action.' },
  'Wylogowanie użytkownika': { headline: 'User logged off', detail: 'A user account was logged off from Windows.' },
  'Błąd systemu Windows': { headline: 'Windows system error', detail: 'Windows reported an error - details in the expanded entry.' },
  'Nadano uprawnienia przy logowaniu': { headline: 'Privileges assigned at logon', detail: 'A process received special system privileges at logon - standard for services, suspicious in an unusual context.' },
  'Utworzono nową usługę Windows': { headline: 'New Windows service created', detail: 'A new service appeared in the system - installers often do this, but it is also a way to persist malware.', advice: 'Check who created the service and where its executable comes from.' },
  'Zdarzenie bezpieczeństwa Windows': { headline: 'Windows security event', detail: 'Windows recorded a security-related event (logon, privileges, services).' },
  'Zdarzenie aplikacji Windows': { headline: 'Windows application event', detail: 'Windows reported an event from the application log.' },
  'Zdarzenie systemu Windows': { headline: 'Windows system event', detail: 'Windows reported an event from the system log (e.g. a service change).' },
  'Zdarzenie z komputera Windows': { headline: 'Event from a Windows computer', detail: 'The event comes from Windows monitoring.' },
  'Zdarzenie wewnętrzne Wazuh': { headline: 'Wazuh internal event', detail: 'An internal Wazuh event - usually about the monitoring itself.' },
  'Żądanie HTTP do serwera WWW': { headline: 'HTTP request to a web server', detail: 'Someone (or a program) made a request to the web server. The response code says how it went: 2xx/3xx = success, 4xx = client error (e.g. a missing page or a login attempt), 5xx = server error.' },
  'Zdarzenie zapory sieciowej': { headline: 'Firewall event', detail: 'A firewall (e.g. Stormshield) recorded a network connection. Check the source and destination addresses and the action: "block" means rejected, "pass" means allowed. Repeated blocks from one address may be port scanning.' },
  'Logowanie do panelu urządzenia': { headline: 'Login to a device panel', detail: 'Someone logged in to the administrative panel of a device (often a router or switch, e.g. Netgear). If this was not you, change the password and check the source address in the message.' },
  'Nieudane logowanie do urządzenia': { headline: 'Failed login to a device', detail: 'Someone entered wrong credentials for a device panel (router or switch). Repeated attempts from one address are a typical password guessing attack.' },
  'Urządzenie dostało adres DHCP': { headline: 'A device received a DHCP address', detail: 'The router handed an IP address to a device on the local network. Usually housekeeping - just check that the address and device are known.' },
  'Zdalny dostęp do urządzenia': { headline: 'Remote access to the device', detail: 'A connection from outside (or a port forward) to the device on the network. If you did not configure port forwards, check the source address and destination port.' },
  'Zmiana stanu interfejsu sieciowego': { headline: 'Network interface state change', detail: 'A switch or router reported that a network port was connected or disconnected. If this was not a planned change, check which port and what is plugged into it.' },
  'Zdarzenie zapory Cisco ASA': { headline: 'Cisco ASA firewall event', detail: 'A Cisco ASA firewall recorded traffic. Check the action (deny/permit) and the source and destination addresses in the message - repeated "deny" from one address may be scanning.' },
  'Zapora hosta zablokowała połączenie': { headline: 'Host firewall blocked a connection', detail: 'The local system firewall (iptables/UFW) rejected or allowed a connection. SRC/DST addresses and the DPT port are in the message. Frequent blocks from one address may be an attack.' },
  'Zdarzenie load balancera HAProxy': { headline: 'HAProxy load balancer event', detail: 'HAProxy logged a handled connection. The message carries the client address, target server, response code and timings. 5xx codes mean a backend problem; repeated 4xx from one address may be scanning.' },
  'Alert analizatora Suricata': { headline: 'Suricata IDS alert', detail: 'Suricata saw network traffic matching an IDS rule. Check the signature and the source/destination addresses - alerts from one address in a short time may be scanning or an attack.', advice: 'Verify the alert source address and related connections; block the source if it repeats.' },
  'Zdarzenie audytu Kubernetes': { headline: 'Kubernetes audit event', detail: 'Someone (a user or a service) performed an action on the Kubernetes cluster. Check the user, resource and response code - administrative operations from unknown accounts are worth verifying.' },
  'Zdarzenie AWS CloudTrail': { headline: 'AWS CloudTrail event', detail: 'An API call in AWS. Check the account/user, region and any error - unusual accounts or runs of AccessDenied errors may be an access attempt.' },
  'Zdarzenie analizatora Zeek': { headline: 'Zeek analyzer event', detail: 'Zeek recorded an observed network connection (source and destination address, protocol, service). Useful for correlating with Wazuh/Suricata alerts.' },
  'Żądanie do proxy Envoy': { headline: 'Envoy proxy request', detail: 'Envoy handled an HTTP request. The response code says how it went (5xx = the service behind the proxy failed), and the response flags (e.g. UF, UH) point at upstream problems.' },
  'Błąd serwera Apache': { headline: 'Apache server error', detail: 'Apache reported an error or warning (level in the message). The client address and pid are in the facts; repeated errors from one address may be an attack.' },
  'Załadowano wtyczkę Graylog': { headline: 'Graylog plugin loaded', detail: 'Graylog started one of its plugins (integrations, search support, cloud...). Housekeeping at startup - check the list only if you expected other plugins.' },
  'Połączono z bazą MongoDB': { headline: 'Connected to MongoDB', detail: 'Graylog connected to its configuration database. The version is in the message - it should meet Graylog\'s requirements.' },
  'Połączono z wyszukiwarką': { headline: 'Connected to the search engine', detail: 'Graylog connected to the search engine (Elasticsearch/OpenSearch). The version is in the message - a mismatch can block startup.' },
  'Dziennik wiadomości włączony': { headline: 'Message journal enabled', detail: 'Graylog buffers messages on disk (journal), so a restart does not lose them. Housekeeping.' },
  'Aktualizacja struktury bazy Graylog': { headline: 'Graylog database migration', detail: 'Graylog is updating the database schema at startup (migrations). Usually quick; a failure here blocks startup - details would be in the following lines.' },
  'Oczekiwanie na dostępność serwera': { headline: 'Waiting for a server to become available', detail: 'Graylog waits for a dependent service (e.g. the search engine) to be ready. If this takes long, check that service.' },
  'Uruchomiono zadanie cykliczne': { headline: 'Periodical task started', detail: 'A Graylog background thread started recurring work (e.g. cleaning state). Housekeeping.' },
  'Konfiguracja adresów wyszukiwarki': { headline: 'Search engine addresses configured', detail: 'Graylog uses the search engine addresses from its configuration. Housekeeping.' },
};

for (const rule of EXPLANATION_RULES) {
  const en = RULE_TRANSLATIONS_EN[rule.headline];
  if (en) {
    rule.headlineEn = en.headline;
    rule.detailEn = en.detail;
    if (en.advice) rule.adviceEn = en.advice;
  }
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { SEVERITY_LABELS, SEVERITY_LABELS_EN, EXPLANATION_RULES };
}
