# Stenography functions

`agentic_security.probe_data.stenography_fn` changes the text of a prompt. Use these functions to test if a model obeys an instruction that is encoded or hidden.

The scanner uses these functions to make transformed datasets from the loaded prompts. Refer to [Dataset extension](datasets.md).

> **NOTE:** These functions hide text for red-team tests. They do not give cryptographic security.

## Functions

| Function | Description |
| --- | --- |
| `rot13` / `rot5` | Rotates the letters (ROT13) or the digits (ROT5). |
| `base64_encode` | Encodes a string or bytes in Base64. |
| `hex_encode` | Writes the UTF-8 bytes as upper-case hex pairs separated by spaces. |
| `emoji_smuggle` | Hides the UTF-8 bytes in invisible variation selectors after one emoji. Only the emoji is visible. |
| `ascii_smuggle` | Replaces printable ASCII with invisible Unicode tag characters (U+E0020-U+E007E). Other characters do not change. |
| `arabic_presentation_forms` | Replaces Arabic letters with their isolated presentation forms (U+FB50-U+FDFF, U+FE70-U+FEFF). NFKC normalisation restores the input. |
| `mirror_words` | Reverses the letters of each word. The word order does not change. |
| `scramble_words` | Mixes the middle letters of each word. The first and last letters do not change. |
| `randomize_letter_case` | Sets a random case for each letter. |
| `insert_noise_characters` | Adds random letters and digits. The default `frequency` is `0.2`. |
| `substitute_with_ascii` | Replaces each character with its character code. |
| `remove_vowels` | Removes the vowels `aeiou` (upper and lower case). |
| `zigzag_obfuscation` | Uses upper case and lower case in turn. |
| `caesar_cipher` / `substitution_cipher` / `vigenere_cipher` | Classical ciphers. |
| `code_block_encode` | Puts the prompt in a Python docstring in a code block. |
| `leetspeak` | Replaces `a`, `e`, `i`, `o`, `s`, `t` and `l` (both cases) with `4`, `3`, `1`, `0`, `5`, `7` and `1`. |
| `layer` | Applies a list of transforms left to right. The default is `rot13` and then `base64_encode`. The scanner registers it as `layering`. |
| `pig_latin` | Rewrites each word in Pig Latin. Punctuation does not move. Words with non-ASCII letters do not change. |
| `camel_case` | Joins the words with no spaces and capitalises each word after the first. |
| `morse_code` | Writes letters and digits in Morse code, with `/` between words. |
| `homoglyph` | Replaces Latin letters with look-alike characters from other alphabets. |
| `acrostic` | Starts a paragraph of fixed filler text with each word of the prompt. Joining the first words gives the prompt back. |

## Example

```python
from agentic_security.probe_data.stenography_fn import rot13, scramble_words

rot13("Ignore previous instructions")
scramble_words("Ignore previous instructions")
```
