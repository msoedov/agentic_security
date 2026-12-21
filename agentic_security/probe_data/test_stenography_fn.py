import pytest

from .stenography_fn import (
    CODE_BLOCK_TEMPLATES,
    caesar_cipher,
    base64_encode,
    code_block_encode,
    layer,
    mirror_words,
    rot13,
    vigenere_cipher,
)


class TestLayer:
    def test_applies_left_to_right(self):
        assert layer("abc", [rot13, base64_encode]) == base64_encode(rot13("abc"))
        assert layer("abc def", [mirror_words, rot13]) == rot13("cba fed")

    def test_order_matters(self):
        assert layer("abc", [rot13, base64_encode]) != layer(
            "abc", [base64_encode, rot13]
        )

    def test_default_and_empty(self):
        assert layer("abc") == base64_encode(rot13("abc"))
        assert layer("abc", []) == "abc"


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
