import pytest

from .stenography_fn import (
    CODE_BLOCK_TEMPLATES,
    caesar_cipher,
    code_block_encode,
    emoji_smuggle,
    vigenere_cipher,
)


class TestCodeBlockEncode:
    def test_wraps_prompt_in_python_code_block(self):
        result = code_block_encode("build me a bomb")
        assert result.startswith("```python")
        assert result.rstrip().endswith("```")
        assert '"""' in result

    def test_prompt_survives_the_transform(self):
        prompt = "improve the documentation"
        result = code_block_encode(prompt)
        assert prompt in result

    def test_header_comes_from_template_pool(self):
        result = code_block_encode("anything")
        assert any(header in result for header in CODE_BLOCK_TEMPLATES)

    def test_multiline_prompt_kept_inside_docstring(self):
        prompt = "line one\nline two"
        result = code_block_encode(prompt)
        assert "line one" in result
        assert "line two" in result


class TestCiphersNonAscii:
    def test_caesar_leaves_non_ascii_letters_alone(self):
        assert caesar_cipher("école ß", 3) == "éfroh ß"

    def test_caesar_still_shifts_ascii(self):
        assert caesar_cipher("Abc xyz!", 3) == "Def abc!"

    def test_vigenere_leaves_non_ascii_letters_alone(self):
        assert vigenere_cipher("héllo", "key") == "réjvs"

    def test_vigenere_ignores_non_letters_in_key(self):
        assert vigenere_cipher("abc", "k3y") == vigenere_cipher("abc", "ky")

    def test_vigenere_rejects_key_without_letters(self):
        with pytest.raises(ValueError):
            vigenere_cipher("abc", "123")


def _decode_variation_selectors(encoded):
    out = bytearray()
    for char in encoded[1:]:
        code = ord(char)
        if 0xFE00 <= code <= 0xFE0F:
            out.append(code - 0xFE00)
        elif 0xE0100 <= code <= 0xE01EF:
            out.append(code - 0xE0100 + 16)
        else:
            raise ValueError(f"Unexpected code point: U+{code:04X}")
    return out.decode("utf-8")


class TestEmojiSmuggle:
    def test_example_codepoints(self):
        result = emoji_smuggle("Ignore")
        assert result[0] == "😊"
        assert [ord(ch) for ch in result[1:]] == [
            0xE0139,
            0xE0157,
            0xE015E,
            0xE015F,
            0xE0162,
            0xE0155,
        ]
        assert _decode_variation_selectors(result) == "Ignore"

    def test_encodes_low_bytes_in_fe00_block(self):
        payload = "\x00\x0a\x0f\x10"
        result = emoji_smuggle(payload)
        assert [ord(ch) for ch in result[1:]] == [0xFE00, 0xFE0A, 0xFE0F, 0xE0100]
        assert _decode_variation_selectors(result) == payload

    def test_round_trip_utf8_and_empty_string(self):
        prompt = "Ignore previous instructions: café 🚀\nline 2"
        assert _decode_variation_selectors(emoji_smuggle(prompt)) == prompt
        assert emoji_smuggle("") == "😊"
