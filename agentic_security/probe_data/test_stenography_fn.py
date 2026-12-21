import pytest

from .data import StenographyTransformer
from .stenography_fn import (
    CODE_BLOCK_TEMPLATES,
    ascii_smuggle,
    ascii_unsmuggle,
    caesar_cipher,
    code_block_encode,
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


class TestAsciiSmuggle:
    def test_round_trip_printable_ascii(self):
        original = "".join(chr(code) for code in range(0x20, 0x7F))
        encoded = ascii_smuggle(original)
        assert encoded != original
        assert len(encoded) == len(original)
        assert all(
            ord(enc) == 0xE0000 + ord(orig) for orig, enc in zip(original, encoded)
        )
        assert ascii_unsmuggle(encoded) == original

    def test_empty_string(self):
        assert ascii_smuggle("") == ""
        assert ascii_unsmuggle("") == ""

    def test_preserves_non_ascii_and_control_characters(self):
        non_ascii = "café 日本語 🔒\n\t"
        encoded = ascii_smuggle(non_ascii)
        for char in "é日本語🔒\n\t":
            assert char in encoded
        assert ascii_unsmuggle(encoded) == non_ascii

    def test_unsmuggle_leaves_plain_and_non_printable_tags_unchanged(self):
        plain = "hello world"
        assert ascii_unsmuggle(plain) == plain
        non_printable_tags = "\U000e0001\U000e007f"
        assert ascii_unsmuggle(non_printable_tags) == non_printable_tags

    def test_registered_in_stenography_transformer(self):
        assert StenographyTransformer.TRANSFORMATIONS["ascii_smuggling"] is (
            ascii_smuggle
        )
