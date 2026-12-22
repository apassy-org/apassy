# Apassy · Design system 0.9

Projekt interfejsu macOS i iOS. Dane w przykładach są syntetyczne. Rozmiary podano w punktach. Reguły dostępności i zachowanie gestów wymagają weryfikacji na urządzeniach. [Tokeny projektu](Apassy.tokens.json) określają kolory, wymiary i stany komponentów. [Plan wdrożenia](../apple-r9-plan.md) opisuje zakres aplikacji natywnych.

## Podstawy

SF Pro do nazw, SF Mono do poleceń i nazw zmiennych. Tekst podstawowy 14 pt na Macu i 17 pt na iOS. Bazowe odstępy 4, 8, 12, 16, 20, 24 i 32 pt. Użyj Dynamic Type na iOS i zachowaj kolejność czytania.

| Rola | Ciemny | Jasny |
|---|---|---|
| bg | #0A0A0A | #FCFCFC |
| panel | #111111 | #FFFFFF |
| fg | #F5F5F5 | #27272A |
| mut | #A3A3A3 | #64646C |
| stroke | #282828 | #E4E4E7 |
| raised | #1B1B1B | #F3F3F5 |
| edge | #393939 | #D1D1D6 |
| blue | #346BF1 | #1B4ED8 |
| link | #85B0FF | #1B4ED8 |
| selection | #121D32 | #ECF3FF |
| outline | #33558C | #97B9FA |
| ok | #43D7A0 | #007555 |
| warn | #FFB34C | #945000 |
| bad | #FF737B | #B91E29 |
| warningBg | #312108 | #FCF1DF |
| dangerBg | #301214 | #FCEBEC |
| successBg | #0A2A21 | #DFF6ED |
| shade | #00000094 | #11151F4D |
| cast | #0000006B | #141B2D29 |
| track | #3A3A3A | #B0B0B5 |

## Zakres projektu

Apassy obsługuje loginy, klucze API i SSH, bazy danych oraz wpisy własne (Other). Wersja 0.9 pokazuje osobne szablony dla kolejnych typów. Import z 1Password może zachować pola jako Other. Nie zakładamy automatycznej migracji. Przechowywanie i synchronizacja plików wymagają dodatkowej obsługi.

Przykład Agent access · Ask every time nie ustanawia zasad dostępu. Formy wprowadzania danych, podgląd, kopiowanie i eksport są symulowane. Opisy stanów i dostępności określają projekt docelowy. Galeria pokazuje wybrane stany.

## Karty

Wzorzec obowiązuje w szczegółach wpisu, w panelu wyboru i w potwierdzeniach. Zachowaj kolejność od identyfikacji obiektu do decyzji. Omiń puste sekcje.

| Element | macOS | iOS |
|---|---|---|
| Kontener | Rozwinięty wiersz lub panel 500 pt | Szczegóły lub arkusz od dołu |
| Tytuł | 17 pt, do lewej | 17 pt, pośrodku |
| Tożsamość wpisu | Ikona 40 pt, odstęp 12 pt | Ikona 40 pt, odstęp 12 pt |
| Podpis | 13 pt | 14 pt |
| Margines | 20 pt | 20 pt |
| Wiersz danych | od 44 pt | od 56 pt |
| Główna akcja | 34 pt | 48 pt |

Panel używa kolorów panel, edge i stroke. Tekst korzysta z fg i mut. Dla interakcji zarezerwuj link, selection i blue. Zmiana uprawnień wymaga słownego opisu. Warstwę informacyjną buduj z wierszy bez dodatkowych ramek.

### K01 · Jedna karta, jeden przedmiot decyzji

**Budowa**

Nagłówek nazywa czynność. Ikona 40 pt, nazwa i krótki opis identyfikują wpis. Kolejne wiersze pokazują szczegóły. Najważniejsza akcja kończy kartę.

**Zachowanie**

Na Macu panel ma 500 pt szerokości i promień 16 pt. Na iPhonie arkusz zajmuje szerokość ekranu i ma górne narożniki 24 pt. Wspólny margines wynosi 20 pt.

**Stany i wyjątki**

Do oddzielania grup służą odstępy i cienkie linie. Tło panelu i obrys pochodzą ze wspólnej palety. Niebieski oznacza akcję lub zaznaczenie.

**Dostępność**

Nagłówek ma co najmniej 56 pt wysokości. Przy dużym tekście treść może rosnąć i przewijać się. Zamknięcie i powrót zachowują oddzielne etykiety.

Przykłady w katalogu — Przeniesienie, Udostępnienie, Opcje, iPhone

### K02 · Jedna struktura dla różnych typów wpisu

**Budowa**

Ikona i nazwa pochodzą z listy. Sejf, typ i lokalizacja tworzą opis. Pod nim znajdują się nazwane pola i zasady dostępu.

**Zachowanie**

Na Macu wpis rozwija się w tabeli. Na iOS otwiera szczegóły z akcją Move w pasku narzędzi. Odsłonięcie lub skopiowanie dotyczy jednego pola.

**Stany i wyjątki**

Wydawca, sieć płatnicza i termin ważności są danymi. Wiersz bez wartości opcjonalnej pomijamy. Nie pokazujemy poufnych danych na ilustracji.

**Dostępność**

Wiersze mają co najmniej 44 pt na Macu i 56 pt na iOS. Przy wielu sekretach nazwa zmiennej jest pod etykietą, a przyciski pozostają przy właściwym polu.

Przykłady w katalogu — Karta, Paszport, Plik, SSH, Kilka sekretów, Mac

### K03 · Kto zyska lub straci dostęp

**Budowa**

Po lewej awatar 32 pt i imię z nazwiskiem, po prawej uprawnienie lub skutek. Gdy liczy się źródło dostępu, pokaż je pod nazwą osoby.

**Zachowanie**

Przed przeniesieniem pokaż ścieżkę źródłową i docelową. Oblicz zmianę dla każdej osoby z uwzględnieniem wszystkich jej uprawnień.

**Stany i wyjątki**

W obrębie sejfu może pozostać dostęp przez inny folder. Przeniesienie między sejfami wymaga uprzedzenia o utracie powiązań i bezpośrednich udostępnień.

**Dostępność**

Czytaj imię i zmianę razem. Tekst Lose access, Gain access lub Keep access musi być zrozumiały bez koloru.

Przykłady w katalogu — Osoby, Zmiana folderu, Zmiana sejfu, iPhone

### K04 · Stałe miejsce na decyzję

**Budowa**

Pasek kończy kartę. Wyróżnij najwyżej jedną akcję. Jeśli system czeka na biometrię, pokaż jej stan. Zachowaj możliwość odmowy.

**Zachowanie**

Na Macu przycisk ma 34 pt wysokości, na iOS 48 pt. Minimalny cel interakcji na iOS wynosi 44 pt. Powrót zachowuje wcześniejszy wybór.

**Stany i wyjątki**

Wybór celu, potwierdzenie, oczekiwanie na Touch ID i dodatkowe ostrzeżenie mają tę samą kolejność czytania. Przy braku celu przejście dalej jest nieaktywne.

**Dostępność**

Opisz powód ostrzeżenia i czynność przycisku. Wygaśnięcie prośby wyłącza zgodę. Kolor ostrzeżenia wspiera tekst i symbol.

Przykłady w katalogu — Touch ID, Konflikt, Wybór, Potwierdzenie, Face ID

## Atomy

Pojedyncze kontrolki i oznaczenia. Każdy atom ma jedną rolę i nazwę dla czytnika ekranu.

### A01 · Przycisk z ikoną

**Budowa**

Jeden symbol na przezroczystym lub systemowym tle. Cel na Macu od 28 pt, na iOS od 44 pt.

**Zachowanie**

Działanie wskazuje ikona. Na Macu etykieta pojawia się po najechaniu.

**Stany i wyjątki**

Spoczynek, wskazanie kursorem, fokus, wciśnięcie i niedostępność. Tylko jedna akcja przy aktywacji.

**Dostępność**

Nazwa zawiera obiekt, np. „Copy JWT secret”. Aktualizuj nazwę po zmianie stanu.

Przykłady w katalogu — Kopiowanie, Odświeżanie, Blokada

### A02 · Przycisk filtra

**Budowa**

Krótka nazwa i tło zaznaczenia. Widoczna wysokość 30–34 pt, cel na iOS co najmniej 44 pt.

**Zachowanie**

Jeden aktywny filtr w grupie. Zmiana zawęża bieżący wynik i zachowuje zapytanie.

**Stany i wyjątki**

Zwykły, zaznaczony, fokus i brak dopasowań. Zaznaczenie pozostaje widoczne też przy pustej liście.

**Dostępność**

Czytnik ogłasza nazwę oraz wybrany stan. Przy dużym tekście pasek przewija się w poziomie.

Przykłady w katalogu — Wybrany, Dostępny, iPhone

### A03 · Oznaczenie wyniku

**Budowa**

Symbol i tekst. Sukces jest zielony, odmowa czerwona, uwaga bursztynowa.

**Zachowanie**

Używaj słowa opisującego wynik. Zgoda dotyczy dostępu, powodzenie polecenia ma własny stan.

**Stany i wyjątki**

Allowed, Denied oraz Outdated. Przed odpowiedzią nie pokazuj wyniku.

**Dostępność**

Zawsze czytelne bez koloru. Symbol i tekst czytamy razem tylko raz.

Przykłady w katalogu — Zgoda, Odmowa, Stary raport

### A04 · Podpowiedź klawiaturowa

**Budowa**

Znak klawisza, obrys i stała wysokość 20 pt.

**Zachowanie**

Pokazuj tylko skrót możliwy w bieżącym kontekście. ⌘K prowadzi do sejfu, ⌘F otwiera wyszukiwanie lokalne.

**Stany i wyjątki**

Skrót kopiowania dotyczy jedynego sekretu. Dla kilku sekretów znika.

**Dostępność**

Komenda ma tekstową nazwę. Sam skrót nie zastępuje przycisku.

Przykłady w katalogu — Szukaj, Kopiuj

## Molekuły

Małe grupy kontrolek służące jednemu zadaniu, np. skopiowaniu konkretnego sekretu.

### M01 · Wiersz pojedynczego sekretu

**Budowa**

Etykieta pola i nazwa zmiennej, maska o stałej długości, osobne przyciski oka i kopii.

**Zachowanie**

Odkrycie dotyczy wyłącznie jednego pola. Zmiana zaznaczenia i blokada ponownie maskują wartość.

**Stany i wyjątki**

Zamaskowany, odsłonięty, potwierdzenie kopiowania i błąd. Informacja zwrotna zawiera nazwę pola, nigdy wartość.

**Dostępność**

Każdy przycisk nazywa pole. Dostępny opis ukrytej wartości brzmi „Hidden”. Przy dużym tekście akcje przechodzą pod etykietę.

Przykłady w katalogu — Mac, iPhone

### M02 · Nagłówek tabeli

**Budowa**

Nazwa kolumny oraz opcjonalna strzałka sortowania. Odstępy i wyrównanie wspólne z wartościami.

**Zachowanie**

Sortowanie w sejfie odwraca kierunek po ponownym kliknięciu. W kolejce obowiązuje czas do wygaśnięcia, w historii czas decyzji.

**Stany i wyjątki**

Sejf ma sześć nazwanych kolumn. Lista próśb odróżnia „Time left” od „Decided at”. Agent ma osobne kolumny liczby i odsetka próśb.

**Dostępność**

Nazwa kolumny jest powiązana z komórkami. Kierunek sortowania jest ogłaszany. Na wąskim ekranie drugorzędne pola trafiają do opisu wiersza.

Przykłady w katalogu — Sejf, Kolejka, Historia, Agenci

### M03 · Pole wyszukiwania

**Budowa**

Lupa, precyzyjny zakres, tekst, usunięcie zapytania. W trybie tymczasowym dochodzi zamknięcie.

**Zachowanie**

Sejf na Macu stale udostępnia pole. W prośbach i agentach lupa rozwija pole obok filtrów. Tylko na iOS pociągnięcie listy w dół od początku odsłania pole nad pierwszym wierszem.

**Stany i wyjątki**

Spoczynek, fokus, tekst, pusty wynik, wyczyszczenie i koniec szukania. Filtrowanie obejmuje nazwy i metadane.

**Dostępność**

Zakres w etykiecie dostępności. Na Macu Esc czyści lokalne zapytanie, potem zwija pole. Na iPhonie Done kończy tryb.

Przykłady w katalogu — Stałe, Zwinięte, Rozwinięte, iPhone

### M04 · Źródło i data raportu

**Budowa**

Nazwa Maca, data utworzenia, opcjonalne podsumowanie tygodnia i strzałka szczegółów.

**Zachowanie**

Pokaż dane z konkretnego komputera i sejfu. Czas utworzenia pochodzi z generatedAt. Bieżące połączenie wymaga osobnego sygnału.

**Stany i wyjątki**

Ponad 24 h oznacza stary raport. Bez raportu pomiń liczby. Gdy brakuje wyłącznie daty, nie przypisuj urządzeniu awarii.

**Dostępność**

Podaj pełną datę i strefę czasową czytnikowi. Identyczne nazwy rozróżnij nazwą sejfu albo numerem urządzenia.

Przykłady w katalogu — Aktualny, Historyczny, Brak

### M05 · Wiersz ustawień

**Budowa**

Ikona, nazwa, opcjonalny opis i pojedynczy element sterujący.

**Zachowanie**

Strzałka otwiera podrzędny widok. Przełącznik zmienia jedną wartość. Plan na iOS jest informacją do odczytu.

**Stany i wyjątki**

Wartość, przełącznik, przejście, akcja z potwierdzeniem i tryb tylko do odczytu.

**Dostępność**

Czytnik odróżnia stan przełącznika od przycisku i zwykłego tekstu. Opis może zająć kilka wierszy.

Przykłady w katalogu — Przełącznik, Przejście, Tylko odczyt

### M06 · Pasek decyzji

**Budowa**

Sekcja biometrii, jawna odmowa i alternatywna weryfikacja.

**Zachowanie**

W trybie automatycznym Return nie wyraża zgody. Przy rozbieżności projektów użytkownik wybiera odpowiedź jawnie.

**Stany i wyjątki**

Oczekiwanie, ponowienie, odrzucenie, niedostępność, zakończenie. Wygasła prośba traci akcje.

**Dostępność**

Ustaw widoczny fokus, opisuj zakres zezwolenia i oddziel przycisk odmowy. System obsługuje właściwą biometrię.

Przykłady w katalogu — Touch ID, Ryzyko, Face ID

### M07 · Dane osobowe i płatnicze

**Budowa**

Etykieta, stała maska i osobne przyciski podglądu i kopii. Data ważności jest czytelna bez odkrywania numeru.

**Zachowanie**

Każda akcja obejmuje dokładnie jedno pole. Zwinięcie wpisu, zmiana ekranu lub blokada aplikacji ponownie zasłaniają treść.

**Stany i wyjątki**

Zasłonięte, jawne, skopiowane i niedostępne. Jeśli polityka zabrania kopiowania lub podglądu, pomiń daną akcję. Nie wyświetlaj wartości w potwierdzeniu.

**Dostępność**

Przycisk zawiera nazwę pola i aktualną akcję. Wartości ukryte nie mogą trafiać do czytnika ani opisu grafiki.

Przykłady w katalogu — Numer karty, Data ważności, Numer dokumentu, IBAN

### M08 · Nazwa i krótki opis

**Budowa**

Jedna ikona, nazwa wpisu, typ i szczegół rozpoznawczy. Na Macu metadane mają własne kolumny.

**Zachowanie**

Dla płatności pokaż sieć lub walutę. Dla dokumentu kraj i rok ważności. Dla pliku rozszerzenie i rozmiar. Dla notatki pomiń fragment tekstu.

**Stany i wyjątki**

Nazwa może się powtarzać. Wtedy dodaj folder i drugą jawną cechę. Nazwa pliku na dysku nie jest domyślną nazwą wpisu.

**Dostępność**

Czytaj kolejno nazwę, typ i widoczny opis. Pomiń dekoracyjny symbol. Przy dużym tekście przenieś metadane do kolejnego wiersza.

Przykłady w katalogu — Płatność, Notatka, Plik, Wi-Fi

### M09 · Bieżąca lokalizacja

**Budowa**

Sejf i kolejne poziomy folderów. Widoczny rodzic jest przyciskiem, a bieżący folder zamyka ścieżkę.

**Zachowanie**

Strzałka wraca do poprzedniego zakresu i miejsca na liście. Wybór rodzica w ścieżce pokazuje jego zawartość. Wybór sejfu w ścieżce zawęża do niego listę.

**Stany i wyjątki**

Poziom główny, podfolder, długie nazwy i folder usunięty na innym urządzeniu. Pomiń środkowe nazwy na wąskim ekranie.

**Dostępność**

Czytnik zna pełną ścieżkę. Przyciski mają nazwy z celem przejścia, zamiast samej strzałki.

Przykłady w katalogu — Mac, iPhone, Sejf

### M10 · Osoba, źródło i uprawnienie

**Budowa**

Inicjały, nazwa, miejsce nadania, prawo odczytu lub edycji. Dla właściciela pokaż Owner.

**Zachowanie**

Odnośnik przy wpisie prowadzi do sejfu lub folderu, który nadał dostęp. Akcję odebrania pokaż u źródła. Nie poszerzaj zakresu bez wyjaśnienia.

**Stany i wyjątki**

Bezpośredni, przez folder i przez sejf. Przy kilku ścieżkach podaj wszystkie i zaznacz, co pozostanie po zmianie.

**Dostępność**

Przeczytaj nazwę, uprawnienie i źródło razem. Nie polegaj na kolorze inicjałów.

Przykłady w katalogu — Sejf, Folder, Wpis

## Organizmy

Całe sekcje aplikacji. Łączą elementy, dane i reguły działania. Wybierz sekcję i jej stan, potem otwórz ekran, aby sprawdzić interakcję.

### O01 · Tabela i lista sejfu

**Budowa**

Wspólna lista wszystkich odblokowanych sejfów. Nazwa, typ, sejf, folder, szczegóły i ostatnie użycie mają własne kolumny. Na iOS źródło jest pod nazwą.

**Zachowanie**

Kliknięcie folderu zawęża listę w miejscu. Kliknięcie wpisu rozwija jego szczegóły. Strzałki zmieniają zaznaczenie, Return otwiera szczegóły. Na iPhonie dotknięcie prowadzi do szczegółów.

**Stany i wyjątki**

Lista, wyniki, brak dopasowań i blokada. Wyczyszczenie filtrów przywraca listę. Blokada usuwa widoczne metadane.

**Dostępność**

Kolejność od zapytania do wierszy. Podaj liczbę wyników. Zachowaj wybór po sortowaniu, a przy zmianie okna nie obcinaj nagłówków.

Przykłady w katalogu — Tabela, Wyniki, iPhone, Brak wyników

### O02 · Rozwinięty wpis w sejfie

**Budowa**

Nagłówek usługi i wpisu, projekt, typ oraz środowisko. Pod nim osobne sekrety, a na końcu zasada dostępu i ostatnie użycie.

**Zachowanie**

Widoczny jest jeden rozwinięty wpis. Oko i kopiowanie dotyczą jednego pola. ⌘C działa na pojedynczym sekrecie.

**Stany i wyjątki**

Wariant jednego pola i wariant wielu pól zachowują tę samą kolejność. Przy długiej liście przewijamy pola nad paskiem działań.

**Dostępność**

Każde pole ma odrębną nazwę. Po zwinięciu fokus wraca do wiersza. Blokada usuwa odsłonięte wartości z ekranu i czytnika.

Przykłady w katalogu — Trzy sekrety, Jeden sekret, iPhone

### O03 · Wyszukiwanie i odświeżanie na iOS

**Budowa**

Nad pierwszym wierszem stopniowo odsłania się pole wyszukiwania. Głębszy gest odsłania wskaźnik odświeżania nad polem.

**Zachowanie**

Krótki ruch odsłania pole bez otwierania klawiatury. Stuknięcie rozpoczyna edycję. Pociągnięcie dalej i puszczenie odświeża listę. Odległości 32 i 104 pt służą tylko do demonstracji.

**Stany i wyjątki**

Przewinięcie w górę chowa pole. Anulowanie przywraca stan pola sprzed gestu. Odświeżanie zachowuje zakres sejfów, folder i filtr. Progi wymagają próby na telefonie.

**Dostępność**

Oddzielne przyciski lupy i odświeżania są dostępne bez przeciągania. Nie przechwytuj przewijania listy ani dolnej krawędzi systemowej.

Przykłady w katalogu — Lista, Odsłonięte pole, Odświeżanie, Szukaj

### O04 · Kolejka i historia

**Budowa**

Filtry, wyszukiwanie na żądanie, lista oczekujących, lista ostatnich odpowiedzi i licznik.

**Zachowanie**

Najpierw pokaż najkrótszy termin. Rejestruj wynik przy danym Macu i projekcie. Filtr wpływa na widoczne wiersze, globalny licznik zachowuje liczbę oczekujących.

**Stany i wyjątki**

Oczekujące, odpowiedź, pusta kolejka i błąd połączenia. Bez odczytu pokaż ostatnią znaną godzinę.

**Dostępność**

Ogłaszaj zmianę stanu bez odczytywania zegara co sekundę. Uwzględnij nazwę agenta, zasobu i komputera przed akcją.

Przykłady w katalogu — Kolejka, Szukaj, Brak połączenia, iPhone

### O05 · Osobne okno potwierdzenia

**Budowa**

Wariant A. Urządzenie, czas do wygaśnięcia, agent i usługa, zakres, cel, polecenie i pasek decyzji.

**Zachowanie**

Na Macu automatyczny Touch ID wymaga fokusu widocznego okna. Jednorazowe zezwolenie dotyczy konkretnej prośby. Po wygaśnięciu nie można jej zaakceptować.

**Stany i wyjątki**

Oczekiwanie, konflikt projektu, błąd biometrii, odmowa, zgoda lub wygaśnięcie. Wynik może nadejść z innego urządzenia.

**Dostępność**

Nie opieraj ryzyka wyłącznie na kolorze. Wymów nazwy obu projektów. Przy włączonej redukcji ruchu ogranicz animację wejścia.

Przykłady w katalogu — A, Inny projekt, Ponowienie, Po terminie, iPhone

### O06 · Statystyki lokalne i tabela agentów

**Budowa**

Nazwa komputera, okres, wyniki decyzji, wykres dzienny oraz tabela agentów.

**Zachowanie**

Wybór dnia aktualizuje wartości podsumowania i tabeli na Macu. Filtr nazwy zawęża tabelę. Raporty telefonu mają własny zakres.

**Stany i wyjątki**

Wszystkie użycia, wybrany dzień i agent bez użyć. Przy zerowym mianowniku pokaż kreskę. Brak danych nie jest zerem.

**Dostępność**

Każdy słupek ma dzień, liczbę uruchomień i pytań. Zapewnij odczyt tekstowy. Liczby wyrównuj do prawej i stosuj cyfry tabelaryczne.

Przykłady w katalogu — Tydzień, Agent, Brak użyć

### O07 · Decyzje według komputera

**Budowa**

Wybrany sejf, lista komputerów, czas i stan każdego raportu. Po wyborze Maca liczby z siedmiu dni oraz lista lokalnych agentów.

**Zachowanie**

Rozróżniaj wpisy po sejfie, urządzeniu i agencie. Nie sumuj raportów z różnych chwil. Dla jednego Maca można od razu pokazać szczegóły z nazwą i datą.

**Stany i wyjątki**

Raport bieżący, starszy niż 24 godziny, brak raportu i błąd odczytu. Historyczny jest tylko do odczytu. Odświeżenie sprawdza dostępność nowych danych.

**Dostępność**

Czytaj osobno urządzenie, czas raportu i wyniki. Automatyczne oraz własne decyzje pochodzą z tygodniowego podsumowania, bez wnioskowania o dostępności Maca.

Przykłady w katalogu — Cztery Maki, Mac mini, Historyczny, Brak raportu

### O08 · Ustawienia Apassy Connect

**Budowa**

Osobna pozycja w ustawieniach. Nazwa konta, plan, urządzenia oraz czynności dotyczące dostępu.

**Zachowanie**

Mac udostępnia zarządzanie planem i odzyskiwanie. iPhone pokazuje opis planu bez cen i linków. Usunięcie urządzenia jest oddzielne od usunięcia konta.

**Stany i wyjątki**

Konto połączone, pierwsze połączenie i brak dostępu. Akcje nieodwracalne wymagają osobnego potwierdzenia w aplikacji.

**Dostępność**

Utrzymuj logiczną kolejność skupienia. Rozróżnij rolę tekstu informacyjnego i przycisku. Długie opisy mogą się zawijać.

Przykłady w katalogu — macOS, iPhone, Bez konta, Urządzenia

### O09 · Wybór typu i formularz

**Budowa**

Plus lub ⌘N otwiera listę dziesięciu typów z krótkim opisem. Wspólne pola to nazwa i miejsce w sejfie. Pozostałe zależą od typu.

**Zachowanie**

W widoku zbiorczym wybierz sejf docelowy, a potem typ i pola. W makiecie Preview item otwiera przykład. W aplikacji Save powinno wymagać poprawnego formularza.

**Stany i wyjątki**

Wybór, szkic, walidacja pola i anulowanie. Zmiana typu powinna wymagać potwierdzenia, jeśli usuwa wprowadzone dane. Nie zmieniaj automatycznie importowanych wpisów Other.

**Dostępność**

Czytaj nazwę i opis jako jeden przycisk. Po wyborze przenieś fokus do pierwszego pola. Błąd opisuj przy polu i zachowaj resztę danych.

Przykłady w katalogu — Mac, iPhone, Karta, Plik, Błąd

### O10 · Karta płatnicza i rachunek

**Budowa**

Filtr Payments obejmuje kartę i rachunek. Karta pokazuje sieć i termin. Konto pokazuje bank oraz walutę. Numer, posiadacz i dane rozliczeniowe są osobnymi polami.

**Zachowanie**

Kopiowanie dotyczy jednego pola. Wydawca i sieć zajmują jeden wiersz. Pomiń nieuzupełnione dane opcjonalne.

**Stany i wyjątki**

Ważna, wkrótce wygasa, wygasła i brak daty. Wygaśnięcie wymaga tekstu. Kody i numery pozostają poza wyszukiwaniem.

**Dostępność**

Przeczytaj nazwę wydawcy, sieć i termin. Nie udostępniaj czytnikowi ukrytego numeru.

Przykłady w katalogu — Karta, Karta na iOS, Konto, Konto na iOS

### O11 · Chroniona treść notatki

**Budowa**

Tytuł, folder i zasłonięty obszar treści. Po odsłonięciu pojawiają się akapity oraz przyciski ukrycia i kopii.

**Zachowanie**

Wyszukiwanie obejmuje tytuł i folder. Show note odsłania tylko bieżący wpis. Ukrycie usuwa tekst z widoku.

**Stany i wyjątki**

Ukryta, czytana, ponownie ukryta. Po przejściu do innego wpisu, blokadzie lub utracie aktywności wróć do stanu ukrytego.

**Dostępność**

Po odsłonięciu postaw fokus na treści. Nie odczytuj jej automatycznie. Przy ukryciu przywróć fokus na Show note.

Przykłady w katalogu — Ukryta, Czytanie, iPhone, Treść na iOS

### O12 · Plik i podgląd

**Budowa**

Etykieta, format, rozmiar i data dodania. Preview prowadzi do podglądu wewnątrz aplikacji. Export jest odrębną akcją.

**Zachowanie**

Propozycja nowego typu. Przed zapisem potwierdź wybrany plik. Sama lista nie pobiera zawartości ani nie generuje miniatur.

**Stany i wyjątki**

Wybór, pobieranie, dostępny podgląd, nieznany format i błąd. Brak podglądu nie powinien automatycznie uruchamiać eksportu. W przykładzie dostępny jest fikcyjny PDF.

**Dostępność**

Przeczytaj format i rozmiar. Ustal jednoznaczne etykiety dla Preview i Export. Po zamknięciu wróć do tego samego pliku.

Przykłady w katalogu — Wybór, Metadane, Podgląd, Mac

### O13 · Część publiczna i prywatna

**Budowa**

Typ klucza, klucz publiczny i odcisk są oddzielone od klucza prywatnego i hasła. Na iOS te sekcje następują po sobie.

**Zachowanie**

Podstawowa akcja kopiuje wyłącznie klucz publiczny. Dla materiału prywatnego obowiązują uprawnienia danego wpisu. Kopia całego wpisu jest wyłączona.

**Stany i wyjątki**

Klucz chroniony hasłem, bez hasła lub bez możliwości eksportu. Jeśli materiał prywatny jest niedostępny, ukryj powiązane akcje.

**Dostępność**

Etykieta każdej akcji rozróżnia publiczną i prywatną część klucza. Odcisk w rzeczywistej aplikacji musi być dostępny w całości.

Przykłady w katalogu — Mac, iPhone, Część publiczna

### O14 · Dokumenty tożsamości

**Budowa**

Typ dokumentu, kraj wydania i termin ważności. Numer, imię i nazwisko oraz data urodzenia są chronione osobno.

**Zachowanie**

W formularzu można wybrać paszport, dowód lub prawo jazdy. Zmień opis numeru i symbol. Nie umieszczaj zdjęcia, skanu ani danych właściciela na liście.

**Stany i wyjątki**

Ważny, wygasający, wygasły lub bezterminowy. Brak daty wymaga odróżnienia od dokumentu bezterminowego.

**Dostępność**

Odczytuj pełną datę w języku urządzenia. Ukrycie numeru i danych osobowych obejmuje też dostępność oraz wyszukiwanie.

Przykłady w katalogu — Paszport, iPhone, Formularz

### O15 · Login i sieć Wi-Fi

**Budowa**

Wpis usługi zawiera adres, nazwę użytkownika, hasło, opcjonalny kod i informację o passkey. Wi-Fi zawiera nazwę sieci, zabezpieczenie i hasło.

**Zachowanie**

Pokaż wyłącznie dostępne metody. Passkey nie ma akcji kopiowania ani ujawniania. W sieci Wi-Fi nazwa i hasło mają osobne przyciski.

**Stany i wyjątki**

Hasło, passkey, kod jednorazowy lub kilka metod. Po wygaśnięciu kodu przestań udostępniać poprzednią wartość.

**Dostępność**

Każda akcja powinna wymieniać docelowe pole. Nie odczytuj odliczania co sekundę. Obsłuż długie domeny i nazwy sieci.

Przykłady w katalogu — Login, iPhone, Wi-Fi, Sieć na iOS

### O16 · Foldery i wpisy na jednej liście

**Budowa**

Folder jest wierszem z ikoną, nazwą, sejfem i liczbą wpisów. Podfolder wskazuje też rodzica. Folders jest opcjonalnym filtrem typu.

**Zachowanie**

Domyślnie pokaż wszystkie poziomy. Wejście do folderu zawęża tę samą listę do jego dzieci. Wyszukiwanie w folderze obejmuje również podfoldery.

**Stany i wyjątki**

Dwa foldery Billing pozostają osobne. Jeden Stripe przypisany do dwóch folderów w Studio występuje w wynikach raz. W pustym folderze można dodać wpis.

**Dostępność**

Czytaj kolejno nazwę, typ, sejf i lokalizację. Każdy sejf ma podpis. Po powrocie przywróć pozycję i fokus na liście.

Przykłady w katalogu — Wszystko, iPhone, W folderze, Pusty

### O17 · Jeden wpis w wielu folderach

**Budowa**

Każdy folder ma osobne zaznaczenie. Edycja zmienia przypisania do tego samego wpisu.

**Zachowanie**

Przed zmianą porównaj rzeczywisty dostęp przed i po. Pokaż, kto uzyska dostęp, kto go zachowa, kto go utraci. Utworzone linki są osobnymi kopiami.

**Stany i wyjątki**

Jedna lokalizacja, kilka, brak folderu i konflikt. W proponowanym modelu przypisanie do udostępnionego folderu wymaga potwierdzenia właściciela.

**Dostępność**

Odczytaj pełną ścieżkę oraz stan każdego zaznaczenia. Gdy zmienią się uprawnienia, ogłoś skutki przed akcją.

Przykłady w katalogu — Wpis, Wybór, Skutki

### O18 · Synchronizacja całego sejfu

**Budowa**

Właściciel, osoby z rodziny lub zespołu, informacja o wszystkich wpisach i haśle sejfu.

**Zachowanie**

Nowa para kont porównuje sześć słów po wymianie jednorazowego kodu. Obie strony potwierdzają zgodność. Odbiorca dołącza po weryfikacji i wpisaniu hasła sejfu.

**Stany i wyjątki**

Kod wygasa po dziesięciu minutach. Przy różnicy słów zatrzymaj udostępnianie. Zatrzymanie synchronizacji zostawia lokalne kopie.

**Dostępność**

Odczytuj słowa w kolejności z numerami. Udostępnianie całego sejfu zawsze wymienia adresata i sejf.

Przykłady w katalogu — Osoby, Kod, Słowa, Niezgodność, Zatrzymanie

### O19 · Zaproszenie do folderu lub wpisu

**Budowa**

Projekt kolejnego etapu. Zakres, lista osób wraz ze źródłem dostępu, adres i rola.

**Zachowanie**

Odczyt umożliwia poznanie treści. Edytor wysyła zmiany do urządzenia właściciela. Nie może dodawać ani usuwać wpisów w folderze.

**Stany i wyjątki**

Zaproszenie ważne 14 dni, zaakceptowane, oczekiwanie na właściciela i potwierdzony dostęp. Nie oferuj kolejnego udostępnienia podfolderu wewnątrz udostępnionego folderu.

**Dostępność**

Nazwij odbiorcę, zasób, liczbę wpisów i rolę. Wygasłe i oczekujące zaproszenia odróżnij tekstem od dostępu aktywnego.

Przykłady w katalogu — Folder, Wpis, Rola, Odbiorca, Potwierdzenie

### O20 · Jednorazowa lub czasowa kopia

**Budowa**

Zakres, adresaci, czas ważności, możliwość jednokrotnego otwarcia i podgląd zawartości.

**Zachowanie**

Link obejmuje kopię z chwili utworzenia. Domyślna propozycja wymaga sprawdzenia adresu i jednego otwarcia. Po weryfikacji właściciela kopiowanie jest osobną czynnością.

**Stany i wyjątki**

Aktywny, otwarty, odwołany, wygasły, brak Connect lub przekroczony rozmiar. Odwołanie nie kasuje wykonanych kopii ani innych dróg dostępu.

**Dostępność**

Przed potwierdzeniem przeczytaj dokładny zakres, odbiorcę i termin. Nie wypowiadaj treści linku ani sekretów.

Przykłady w katalogu — Opcje, Zakres, Gotowy, Historia, Odwołanie

### O21 · Wybór sejfów i blokada

**Budowa**

All unlocked pokazuje liczbę odblokowanych sejfów. W przełączniku każdy sejf ma osobną akcję Lock lub Unlock.

**Zachowanie**

Wybranie nazwy filtruje widok bez blokowania. Odblokowanie dołącza zawartość do listy. Zablokowanie usuwa wpisy, nazwy folderów i liczniki tego sejfu z widoku i wyszukiwania.

**Stany i wyjątki**

Gdy wszystkie sejfy są zablokowane, pokaż tylko ich nazwy i możliwość odblokowania. W widoku zbiorczym dodawanie wymaga wyboru celu. Filtr nie zmienia uprawnień.

**Dostępność**

Nazwij każdą akcję z nazwą sejfu. Stan blokady odczytuj tekstowo. Podejmując działanie, identyfikuj obiekt przez sejf, typ i identyfikator.

Przykłady w katalogu — Wybór, Po blokadzie, Zablokowane, Dodawanie

## R8 · Foldery i przenoszenie

- Show folders wyłącza wiersze folderów. Wszystkie wpisy pozostają widoczne raz, z informacją o sejfie i położeniu. Ustawienie Open folders staje się nieaktywne do czasu ponownego pokazania folderów.
- Expand in list rozwija folder w tej samej liście. Open separately otwiera folder ze ścieżką. All unlocked obejmuje wszystkie odblokowane sejfy. Wyszukiwanie na Macu jest stale dostępne. Na iOS rozpocznij gest u góry listy i pociągnij ją w dół. Krótki gest odsłania wyszukiwanie, długi odświeża.
- Move… prowadzi przez wybór odblokowanego sejfu, folderu lub No folder, sprawdzenie pełnej ścieżki i wpływu na dostęp, a następnie potwierdzenie. Cancel pozostawia wpis na miejscu.
- W obrębie sejfu wybierasz przenoszone przypisanie, pozostałe zostają. Między sejfami przenosisz cały wpis ze wszystkimi polami. Stare powiązania z folderami i udostępnienia bezpośrednie nie przechodzą do nowego sejfu. Przed potwierdzeniem pokazujemy imienną listę osób, które zyskają lub stracą dostęp, oraz osób, które go zachowają. Jeśli nie da się ustalić pełnej listy, przeniesienie pozostaje zablokowane.
- Wyłącznie lokalny prototyp z fikcyjnymi danymi. Ponowne otwarcie lub wybór przykładu odtwarza dane początkowe.

## R9 · Zachowanie listy na iOS

| Działanie | Rezultat |
|---|---|
| Lista przewinięta | Powrót do pierwszego wiersza |
| Krótkie pociągnięcie od góry | Odsłonięte pole bez fokusu |
| Dotknięcie pola | Edycja w tym samym zakresie |
| Dalsze pociągnięcie i puszczenie | Wskaźnik odświeżania, zachowany folder i filtr |
| Ruch listy w górę | Schowanie nieaktywnego pola |

Na macOS wyszukiwarka w sejfie jest stale widoczna. Dla iOS makieta symuluje współpracę dwóch mechanizmów. Docelową czułość gestów i zachowanie klawiatury sprawdzamy na urządzeniu.

[UIKit · widoczność pola](https://developer.apple.com/documentation/uikit/uinavigationitem/hidessearchbarwhenscrolling) · [UIKit · odświeżanie](https://developer.apple.com/documentation/uikit/uirefreshcontrol)
