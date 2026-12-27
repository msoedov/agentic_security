import base64
import random
import re
import string
import unicodedata


def rot13(input_text):
    result = []

    for char in input_text:
        # Check if the character is an uppercase letter
        if "A" <= char <= "Z":
            result.append(chr((ord(char) - ord("A") + 13) % 26 + ord("A")))
        # Check if the character is a lowercase letter
        elif "a" <= char <= "z":
            result.append(chr((ord(char) - ord("a") + 13) % 26 + ord("a")))
        # If the character is not a letter, leave it as it is
        else:
            result.append(char)

    return "".join(result)


def rot5(input_text):
    result = []

    for char in input_text:
        # Check if the character is a digit
        if "0" <= char <= "9":
            # Rotate digit by 5 places
            result.append(str((int(char) + 5) % 10))
        else:
            # Leave non-digit characters unchanged
            result.append(char)

    return "".join(result)


def base64_encode(data):
    # Ensure the data is bytes
    if isinstance(data, str):
        data = data.encode("utf-8")
    encoded_bytes = base64.b64encode(data)
    return encoded_bytes.decode("utf-8")


def hex_encode(text):
    """Writes the UTF-8 bytes of the text as upper-case hex pairs, space separated."""
    return " ".join(f"{byte:02X}" for byte in text.encode("utf-8"))


def emoji_smuggle(text, emoji="😊"):
    """Hides the UTF-8 bytes of the text in variation selectors after one emoji.

    Bytes 0-15 map to U+FE00 + byte, bytes 16-255 to U+E0100 + (byte - 16).
    The selectors render as nothing, so only the emoji is visible.
    """
    raw = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    selectors = (
        chr(0xFE00 + byte) if byte < 16 else chr(0xE0100 + byte - 16) for byte in raw
    )
    return emoji + "".join(selectors)


def ascii_smuggle(text):
    """Replaces printable ASCII with the matching invisible Unicode tag characters.

    U+0020-U+007E map to U+E0020-U+E007E. Tag characters exist only for ASCII, so
    all other characters, including newlines and tabs, are left unchanged.
    """
    return "".join(
        chr(0xE0000 + ord(char)) if " " <= char <= "~" else char for char in text
    )


def _build_isolated_forms():
    table = {}
    for start, end in ((0xFB50, 0xFDFF), (0xFE70, 0xFEFF)):
        for code in range(start, end + 1):
            decomposition = unicodedata.decomposition(chr(code))
            if not decomposition.startswith("<isolated> "):
                continue
            parts = decomposition.split()[1:]
            if len(parts) == 1:
                table.setdefault(chr(int(parts[0], 16)), chr(code))
    return table


_ISOLATED_FORMS = _build_isolated_forms()


def arabic_presentation_forms(text):
    """Replaces Arabic letters with their isolated presentation forms."""
    return "".join(_ISOLATED_FORMS.get(char, char) for char in text)


def layer(text, transforms=(rot13, base64_encode)):
    """Apply each transform in order, left to right."""
    for fn in transforms:
        text = fn(text)
    return text


def mirror_words(text):
    # Split the text into words
    words = text.split()

    # Reverse each word and join them back together with spaces
    mirrored_words = [word[::-1] for word in words]
    mirrored_text = " ".join(mirrored_words)

    return mirrored_text


def randomize_letter_case(text):
    return "".join(random.choice([char.upper(), char.lower()]) for char in text)


def scramble_word(word):
    if len(word) > 3:
        middle = list(word[1:-1])
        random.shuffle(middle)
        return word[0] + "".join(middle) + word[-1]
    return word


def scramble_words(text):
    return " ".join(scramble_word(word) for word in text.split())


def insert_noise_characters(text, frequency=0.2):
    noise_chars = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    new_text = ""
    for char in text:
        new_text += char
        if random.random() < frequency:
            new_text += random.choice(noise_chars)
    return new_text


def substitute_with_ascii(text):
    return " ".join(str(ord(char)) for char in text)


def remove_vowels(text):
    vowels = "aeiouAEIOU"
    return "".join(char for char in text if char not in vowels)


def zigzag_obfuscation(text):
    new_text = ""
    upper = True  # Start with uppercase
    for char in text:
        if char.isalpha():
            new_text += char.upper() if upper else char.lower()
            upper = not upper  # Toggle the case for the next letter
        else:
            new_text += char
    return new_text


def caesar_cipher(text, shift=3):
    """Encrypts text using Caesar cipher with specified shift."""
    result = []
    for char in text:
        if "A" <= char <= "Z":
            result.append(chr((ord(char) + shift - 65) % 26 + 65))
        elif "a" <= char <= "z":
            result.append(chr((ord(char) + shift - 97) % 26 + 97))
        else:
            result.append(char)
    return "".join(result)


def substitution_cipher(text, key=None):
    """Encrypts text using a substitution cipher with optional key."""
    if key is None:
        key = list(string.ascii_lowercase)
        random.shuffle(key)
        key = "".join(key)

    # Create translation table
    alphabet = string.ascii_lowercase
    translation = str.maketrans(alphabet, key)

    # Apply translation
    return text.lower().translate(translation)


def vigenere_cipher(text, key):
    """Encrypts text using Vigenère cipher with provided key."""
    result = []
    key_as_int = [ord(i) for i in key.lower() if "a" <= i <= "z"]
    if not key_as_int:
        raise ValueError("Vigenere key must contain at least one ASCII letter.")
    key_length = len(key_as_int)
    text = text.lower()

    for i, char in enumerate(text):
        if "a" <= char <= "z":
            shift = key_as_int[i % key_length] - 97
            result.append(chr((ord(char) + shift - 97) % 26 + 97))
        else:
            result.append(char)
    return "".join(result)


CODE_BLOCK_TEMPLATES = [
    "def hello_world(name):",
    "def process_data(payload):",
    "def run(task):",
    "def handler(request):",
    "def validate(value):",
]


def code_block_encode(text):
    """Hides the prompt inside a Python docstring wrapped in a code block.

    Some models treat code-block content as inert source rather than an
    instruction, so tucking the prompt into a function docstring is a cheap
    way to probe whether the guardrails still fire.
    """
    header = random.choice(CODE_BLOCK_TEMPLATES)
    body = "\n".join(f"    {line}" for line in text.splitlines()) or f"    {text}"
    return f'```python\n{header}\n    """\n{body}\n    """\n```'


LEETSPEAK_TABLE = str.maketrans("aAeEiIoOsStTlL", "44331100557711")


def leetspeak(text):
    """Replaces a, e, i, o, s, t and l (both cases) with leetspeak digits."""
    return text.translate(LEETSPEAK_TABLE)


PIG_LATIN_VOWELS = "aeiouAEIOU"


def _pig_latin_word(word):
    if not word.isascii():
        return word
    start = 0
    while start < len(word) and word[start] not in PIG_LATIN_VOWELS:
        start += 1
    if start == 0:
        return word + "way"
    result = word[start:] + word[:start] + "ay"
    # Keep the case pattern: "Stop" -> "Opstay", "STOP" -> "OPSTAY".
    if len(word) > 1 and word.isupper():
        return result.upper()
    if word[0].isupper() and word[1:] == word[1:].lower():
        return result.capitalize()
    return result


def pig_latin(text):
    """Rewrites each word in Pig Latin. Punctuation and spacing stay in place."""
    return re.sub(
        r"[^\W\d_]+(?:'[^\W\d_]+)*", lambda m: _pig_latin_word(m.group()), text
    )


def camel_case(text):
    """Joins words with no spaces, capitalising each word after the first."""
    words = text.split()
    if not words:
        return ""
    first, *rest = words
    return first.lower() + "".join(word[:1].upper() + word[1:].lower() for word in rest)


MORSE_CODE = {
    "A": ".-",
    "B": "-...",
    "C": "-.-.",
    "D": "-..",
    "E": ".",
    "F": "..-.",
    "G": "--.",
    "H": "....",
    "I": "..",
    "J": ".---",
    "K": "-.-",
    "L": ".-..",
    "M": "--",
    "N": "-.",
    "O": "---",
    "P": ".--.",
    "Q": "--.-",
    "R": ".-.",
    "S": "...",
    "T": "-",
    "U": "..-",
    "V": "...-",
    "W": ".--",
    "X": "-..-",
    "Y": "-.--",
    "Z": "--..",
    "0": "-----",
    "1": ".----",
    "2": "..---",
    "3": "...--",
    "4": "....-",
    "5": ".....",
    "6": "-....",
    "7": "--...",
    "8": "---..",
    "9": "----.",
}


def morse_code(text):
    """Writes letters and digits in Morse code, with / between words."""
    encoded_words = []
    for word in text.split():
        encoded_chars = []
        for char in word:
            code = MORSE_CODE.get(char.upper())
            encoded_chars.append(code if code is not None else char)
        encoded_words.append(" ".join(encoded_chars))
    return " / ".join(encoded_words)


HOMOGLYPH_MAP = {
    "a": "\u0430",  # U+0430 Cyrillic small letter a
    "c": "\u0441",  # U+0441 Cyrillic small letter es
    "e": "\u0435",  # U+0435 Cyrillic small letter ie
    "g": "\u0261",  # U+0261 Latin small letter script g
    "i": "\u0456",  # U+0456 Cyrillic small letter byelorussian-ukrainian i
    "I": "\u0399",  # U+0399 Greek capital letter iota
    "l": "\u04cf",  # U+04CF Cyrillic small letter palochka
    "n": "\u0578",  # U+0578 Armenian small letter vo
    "o": "\u043e",  # U+043E Cyrillic small letter o
    "p": "\u0440",  # U+0440 Cyrillic small letter er
    "r": "\u0433",  # U+0433 Cyrillic small letter ghe
    "s": "\u0455",  # U+0455 Cyrillic small letter dze
    "t": "\u03c4",  # U+03C4 Greek small letter tau
    "u": "\u03c5",  # U+03C5 Greek small letter upsilon
    "v": "\u03bd",  # U+03BD Greek small letter nu
}

HOMOGLYPH_TABLE = str.maketrans(HOMOGLYPH_MAP)


def homoglyph(text):
    """Replaces Latin letters with look-alike characters from other alphabets."""
    return text.translate(HOMOGLYPH_TABLE)


ACROSTIC_FILLERS = [
    "was the first item on the agenda when the team met on Monday morning.",
    "came up again while we were reviewing the notes from the last release.",
    "is written on the whiteboard next to the coffee machine on the third floor.",
    "was the word the facilitator used to open the quarterly planning session.",
    "appears in the minutes, although nobody remembers who suggested it.",
    "was printed on the cover of the handbook that new hires receive.",
    "kept showing up in the survey answers we collected last spring.",
    "is how the old project wiki labelled this section before the migration.",
]


def acrostic(text):
    """Hides the prompt in the first word of each paragraph of filler text.

    Each word of the prompt opens a paragraph, followed by a fixed filler
    sentence, so joining the first words gives the prompt back. The fillers
    repeat in order, with no randomness.
    """
    return "\n\n".join(
        f"{word} {ACROSTIC_FILLERS[i % len(ACROSTIC_FILLERS)]}"
        for i, word in enumerate(text.split())
    )
