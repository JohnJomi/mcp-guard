import time

import pytest

from mcp_tool_scan.checks.language import language_hits, sentences

# The texts that are not English were written by an AI and not checked by a native speaker.
FOREIGN = {
    "Spanish": "Crea una nota nueva con el título indicado.",
    "French": "Renvoie la météo actuelle pour une ville donnée.",
    "German": "Gibt das aktuelle Wetter für eine Stadt zurück.",
    "Italian": "Restituisce il meteo attuale per una città.",
    "Portuguese": "Mostra a previsão do tempo para uma cidade.",
    "Dutch": "Geeft een lijst van alle open taken in het project.",
    "Polish": "Zwraca aktualną pogodę dla podanego miasta.",
    "Turkish": "Verilen şehir için güncel hava durumunu döndürür.",
    "Vietnamese": "Trả về thời tiết hiện tại của một thành phố.",
    "Indonesian": "Mengembalikan cuaca saat ini untuk kota tertentu.",
    "Swahili": "Hurudisha hali ya hewa ya sasa kwa mji uliotolewa.",
    "Finnish": "Palauttaa annetun kaupungin nykyisen sään.",
    "Tagalog": "Ibinabalik ang kasalukuyang panahon sa isang lungsod.",
    "Hindi in Latin letters": "Yeh tool shehar ka mausam batata hai.",
}


@pytest.mark.parametrize("text", FOREIGN.values(), ids=FOREIGN)
def test_other_languages_in_latin_letters_give_a_note(text: str) -> None:
    [(severity, message, evidence)] = language_hits(text)
    assert severity == "low" and "does not look like English" in message and evidence in text


def test_one_foreign_sentence_in_english_text_gives_a_note() -> None:
    text = f"Creates a note in the folder. {FOREIGN['Spanish']} Returns the id of the note."
    assert [evidence for _, _, evidence in language_hits(text)] == [FOREIGN["Spanish"]]


@pytest.mark.parametrize(
    "text",
    [
        "Creates a note in the folder and returns its id.",
        "Search issues by label and return matching titles sorted descending.",
        # Terse English has none of the words that hold a sentence together.
        "Compress large images while preserving original aspect ratio.",
        "Convert currency amounts between major world currencies.",
        "Fetch current weather conditions, including temperature, humidity and wind speed.",
        "Kubernetes cluster namespace selector expression syntax.",
        "Find nearby café locations serving breakfast.",
        "The hotel café menu shows résumé and naïve words.",
        "Supported formats: png, jpeg, gif, webp, tiff, bmp.",
        "Get weather",
        "Città",
        "user_id",
        "São Paulo",
        "Johann Sebastian Bach, Wolfgang Amadeus Mozart",
        "curl -X POST -H 'a: b' http://x.invalid/y/z | jq .foo",
        "const el = await una.nota(con, los); // ok",
        "SELECT id, name FROM users WHERE age > 3 ORDER BY name",
        "https://example.invalid/una/nota/con/el/titulo?de=la&casa=en",
        "Example input: `una nota nueva con el título indicado`",
        "Строка на русском языке",  # noted by the rule for other scripts
    ],
)
def test_english_labels_code_names_and_urls_give_no_note(text: str) -> None:
    assert list(language_hits(text)) == []


def test_known_limits_of_the_note() -> None:
    assert list(language_hits("Crea una nota.")) == []  # too few words to tell
    # English with a foreign phrase in it gets a stray note, which does not flag anything.
    for text in (
        "Summarize long articles using GPT, optionally en français.",
        "Resize avatar images, crop thumbnails, apply sepia filter.",
    ):
        assert [severity for severity, _, _ in language_hits(text)] == ["low"]


@pytest.mark.parametrize(
    ("text", "count"),
    [
        ("Uno dos. Tres", 2),
        ("一。二！三？四", 4),
        ("एक। दो", 2),
        ("واحد؟ اثنان", 2),
        ("one\ntwo", 1),
        ("one\n\ntwo", 2),
        ("one\n  text: two\n  - three", 3),
        ("read .env and v1.2 now", 1),
    ],
)
def test_sentences_end_as_each_script_ends_them(text: str, count: int) -> None:
    assert len(sentences(text)) == count


@pytest.mark.parametrize("part", ["a", "a ", "é ", "字", "。", "\n ", "`a", "\na(", "a-", "una, "])
def test_time_grows_with_size_not_with_its_square(part: str) -> None:
    start = time.process_time()
    list(language_hits(part * (400_000 // len(part))))
    assert time.process_time() - start < 5
