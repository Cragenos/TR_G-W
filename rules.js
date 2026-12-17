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
const EXPLANATION_RULES = [
  {
    groups: ['authentication_failures'],
    headline: 'Wiele nieudanych logowań',
    detail: 'Powtarzające się nieudane logowania - typowy sygnał ataku zgadywania hasła (brute force).',
    confidence: 'certain',
  },
  {
    groups: ['authentication_failed'],
    headline: 'Nieudana próba logowania',
    detail: 'Ktoś próbował się zalogować, ale próba została odrzucona - np. błędne hasło. Jeśli powtarza się to często z jednego adresu, może to być próba włamania.',
    confidence: 'certain',
  },
  {
    groups: ['authentication_success'],
    headline: 'Udane logowanie',
    detail: 'Ktoś zalogował się poprawnie. Jeśli to nie Ty lub nie znasz użytkownika, warto sprawdzić.',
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
    confidence: 'certain',
  },
  {
    groups: ['vulnerability-detector'],
    headline: 'Wykryto podatność w oprogramowaniu',
    detail: 'Skaner znalazł podatne oprogramowanie na maszynie - warto zaktualizować.',
    confidence: 'certain',
  },
  {
    pattern: /\bfailed password\b/i,
    headline: 'Nieudane logowanie hasłem',
    detail: 'Serwer odrzucił próbę logowania - ktoś podał złe hasło lub nieznanego użytkownika.',
    confidence: 'likely',
  },
  {
    pattern: /\baccepted password\b/i,
    headline: 'Udane logowanie hasłem',
    detail: 'Ktoś zalogował się poprawnie przez hasło.',
    confidence: 'likely',
  },
  {
    pattern: /\binvalid user\b/i,
    headline: 'Próba logowania nieznanym użytkownikiem',
    detail: 'Ktoś użył nazwy użytkownika, która nie istnieje - częsty element skanowania lub ataku.',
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
];

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { SEVERITY_LABELS, EXPLANATION_RULES };
}
