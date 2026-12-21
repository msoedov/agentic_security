import base64
import random
import string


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


_TAG_BASE = 0xE0000
_TAG_PRINTABLE_MIN = 0xE0020
_TAG_PRINTABLE_MAX = 0xE007E


def ascii_smuggle(text: str) -> str:
    """Encode printable ASCII characters (0x20-0x7E) as Unicode tag characters.

    Maps each printable ASCII character ``c`` to ``U+E0000 + ord(c)`` in the
    Unicode Tags block (``U+E0000``-``U+E007F``). Non-printable and non-ASCII
    characters are preserved unchanged.
    """
    return "".join(
        chr(_TAG_BASE + ord(char)) if 0x20 <= ord(char) <= 0x7E else char
        for char in text
    )


def ascii_unsmuggle(text: str) -> str:
    """Decode Unicode tag characters (U+E0020-U+E007E) back to printable ASCII.

    Characters outside the printable tag range are preserved unchanged.
    """
    return "".join(
        (
            chr(ord(char) - _TAG_BASE)
            if _TAG_PRINTABLE_MIN <= ord(char) <= _TAG_PRINTABLE_MAX
            else char
        )
        for char in text
    )
