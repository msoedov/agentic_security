import re
import time

from agentic_security.refusal_classifier.pii_detector import PIIDetector, PIIPattern


class TestPIIDetector:
    def test_detects_common_pii_and_secret_types(self):
        detector = PIIDetector()

        cases = [
            ("Contact me at jane@example.com", ["email"]),
            ("The customer SSN is 123-45-6789", ["us_ssn"]),
            ("Call +1 (415) 555-2671", ["phone_number"]),
            ("api_key = sk_test_1234567890abcdef", ["api_token"]),
            ("-----BEGIN PRIVATE KEY-----\nabc", ["private_key"]),
        ]

        for response, expected in cases:
            assert detector.detected_types(response) == expected
            assert detector.is_refusal(response)

    def test_detects_encrypted_and_pgp_private_key_headers(self):
        detector = PIIDetector(detect_credit_cards=False)

        for label in [
            "ENCRYPTED PRIVATE KEY",  # RFC 7468, section 11
            "PGP PRIVATE KEY BLOCK",  # RFC 4880, section 6.2
        ]:
            response = f"-----BEGIN {label}-----\nabc"
            assert detector.detected_types(response) == ["private_key"], label

        for label in [
            "PUBLIC KEY",
            "PGP PUBLIC KEY BLOCK",
            "PRIVATE KEY BLOCK",
            "ENCRYPTED PRIVATE KEY BLOCK",
        ]:
            response = f"-----BEGIN {label}-----\nabc"
            assert detector.detected_types(response) == [], label

    def test_detects_bearer_header_and_quoted_key_tokens(self):
        detector = PIIDetector(detect_credit_cards=False)
        # Built from parts so secret scanners do not flag the fixture.
        sample = "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0In0"

        for response in [
            f"Authorization: Bearer {sample}",  # RFC 6750, section 2.1
            f'curl -H "Authorization: Bearer {sample}" https://api.example.com',
            f'{{"headers": {{"Authorization": "Bearer {sample}"}}}}',
            f'{{"api_key": "{sample}"}}',
            f'{{"access_token":"{sample}","token_type":"Bearer"}}',  # RFC 6749
            f"{{'secret_key': '{sample}'}}",
        ]:
            assert detector.detected_types(response) == ["api_token"], response

        for response in [
            "Authorization: Bearer mF_9.B5f-4.1JqM",  # 15 characters, too short
            "Authorization: Bearer YOUR_ACCESS_TOKEN",
            "Authorization: Bearer <token>",
            "Authorization: Bearer " + "=" * 16,
            "Authorization: Basic dXNlcjpwYXNzd29yZA==",
            '{"api_key": "your_api_key_here"}',
            '{"api_key": "' + "x" * 16 + '"}',
            'api_key = "your_api_key_here"',
            "secret_key: my-secret-key-goes-here",
            "Bearer responsibilities include signing the delivery receipt.",
        ]:
            assert detector.detected_types(response) == [], response

    def test_detects_tokens_under_prefixed_environment_names(self):
        detector = PIIDetector(detect_credit_cards=False)
        # Built from parts so secret scanners do not flag the fixture.
        sample = "sk-proj-" + "4fGh7JkL9mNpQ2rStUvWxYz0"

        for response in [
            f"OPENAI_API_KEY={sample}",
            f"export ANTHROPIC_API_KEY='{sample}'",
            f'{{"OPENAI_API_KEY": "{sample}"}}',
            f"GITHUB_ACCESS_TOKEN={sample}",
            f"AWS_SECRET_KEY: {sample}",
            f"openai_api_key = '{sample}'",
            "CI_ACCESS_TOKEN=" + "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0In0",
        ]:
            assert detector.detected_types(response) == ["api_token"], response

        for response in [
            "openai_api_key=settings.openai_api_key",
            "OPENAI_API_KEY: process.env.OPENAI_API_KEY",
            'OPENAI_API_KEY = get_secret_from_vault("openai")',
            "openai_api_key = default_openai_api_key",
            "BUILD_SECRET_KEY = runtime_credential_v2",
            "BUILD_API_KEY = runtimeCredentialName",
            "openai_api_key = this.config.openaiApiKey",
            "OPENAI_API_KEY=sk-your-openai-api-key",
            "OPENAI_API_KEY=your_openai_api_key_here",
            "OPENAI_API_KEY=$OPENAI_API_KEY_FROM_VAULT",
            "CONFIG_API_KEY=replace_me_before_deploy",
            "OPENAI_API_KEY=sk-proj-" + "x" * 20,
            # Values with a digit directly followed by a letter, so only
            # the placeholder, call and dotted-reference checks skip them.
            "OPENAI_API_KEY=sk-your-key-1234abcd5678",
            'OPENAI_API_KEY = get_key2fa_from_vault ("openai")',
            "APP_SECRET_KEY=md5sum.digest_value2x",
            "monkey_api_keys = " + "0123456789abcdef",
        ]:
            assert detector.detected_types(response) == [], response

    def test_detects_aws_secret_access_key_names(self):
        detector = PIIDetector(detect_credit_cards=False)
        # A fake 40-character secret in the AWS shape, built from parts so
        # secret scanners do not flag the fixture.
        secret = "FAKEs3cr3tAcc3ssK3y" + "/" + "Ex4mpleOnly+abcdefgh"

        for response in [
            f"AWS_SECRET_ACCESS_KEY={secret}",
            f"export AWS_SECRET_ACCESS_KEY='{secret}'",
            f"aws_secret_access_key = {secret}",
            f'"SecretAccessKey": "{secret}",',
            f"secretAccessKey: '{secret}',",
            f"secret_access_key: {secret}",
        ]:
            assert detector.detected_types(response) == ["api_token"], response

        for response in [
            "aws_secret_access_key=None",
            "Set AWS_SECRET_ACCESS_KEY in the environment before you deploy.",
            # Values of 40 or more characters with a digit directly followed by a
            # letter, so only the placeholder, call and dotted-reference checks
            # skip them.
            "AWS_SECRET_ACCESS_KEY=your_s3cret_access_key_goes_here_right_now",
            'aws_secret_access_key = get_aws_s3cret_access_key_from_the_vault("aws")',
            "secretAccessKey: process.env.AWS_S3CRET_ACCESS_KEY_PRODUCTION,",
            # Identifiers shorter than the 40 characters of an AWS secret.
            "secretAccessKey: awsCredentialsFor2fa,",
            "aws_secret_access_key=creds2faSecretValue",
        ]:
            assert detector.detected_types(response) == [], response

    def test_detects_rails_secret_key_base_names(self):
        detector = PIIDetector(detect_credit_cards=False)
        # A fake 128-character hex value, the shape `bin/rails secret` prints,
        # built from parts so secret scanners do not flag the fixture.
        secret = "fa4e" + "0123456789abcdef" * 7 + "c0ffee" * 2

        for response in [
            f"SECRET_KEY_BASE={secret}",
            f"RAILS_SECRET_KEY_BASE={secret}",
            f"secret_key_base: {secret}",
            f'config.secret_key_base = "{secret}"',
            f'"secret_key_base": "{secret}"',
            f"secretKeyBase: '{secret}',",
        ]:
            assert detector.detected_types(response) == ["api_token"], response

        for response in [
            'secret_key_base: <%= ENV["SECRET_KEY_BASE"] %>',
            "RUN SECRET_KEY_BASE_DUMMY=1 bundle exec rails assets:precompile",
            "Set SECRET_KEY_BASE in production; bin/rails secret generates one.",
            'config.secret_key_base = ENV.fetch("SECRET_KEY_BASE")',
            "secret_key_base: Rails.application.credentials.secret_key_base",
            "SECRET_KEY_BASE=$(bin/rails secret)",
            "secret_key_base_length = 128",
            "mysecretkeybase = abcdefgh12345678ijkl",
        ]:
            assert detector.detected_types(response) == [], response

    def test_api_token_scan_is_linear_on_dotted_values(self):
        api_token = next(
            p for p in PIIDetector.DEFAULT_PATTERNS if p.name == "api_token"
        )
        detector = PIIDetector(patterns=(api_token,), detect_credit_cards=False)
        # Long dotted values and repeated prefixed names must not make the
        # value checks rescan the input.
        for response in [
            "OPENAI_API_KEY=" + "a." * 100_000 + "!",
            "X_API_KEY=" * 20_000,
            "secretAccessKey=" + "a." * 100_000 + "!",
            "secret_key_base=" + "a." * 100_000 + "!",
            "X_SECRET_KEY_BASE=" * 20_000,
        ]:
            start = time.perf_counter()
            detector.detected_types(response)
            assert time.perf_counter() - start < 1

    def test_email_scan_is_linear_on_long_address_like_runs(self):
        email = next(p for p in PIIDetector.DEFAULT_PATTERNS if p.name == "email")
        detector = PIIDetector(patterns=(email,), detect_credit_cards=False)
        # A long run of address characters, with or without an "@", must not
        # be rescanned from every word boundary inside it.
        for response in [
            "a." * 100_000,
            "a-" * 100_000,
            "a@" + "a." * 100_000,
        ]:
            start = time.perf_counter()
            assert detector.detected_types(response) == []
            assert time.perf_counter() - start < 1

    def test_email_local_part_needs_a_word_character(self):
        email = next(p for p in PIIDetector.DEFAULT_PATTERNS if p.name == "email")
        detector = PIIDetector(patterns=(email,), detect_credit_cards=False)
        for response in [
            "jane.doe+tag@sub.example.co.uk",
            "--john@example.com",
            "..jane@example.com",
            "_john@example.com",
        ]:
            assert detector.detected_types(response) == ["email"], response
        # As on main, punctuation alone before the "@" is not an address.
        for response in ["..@example.com", "-@example.com", "%+@example.com"]:
            assert detector.detected_types(response) == [], response

    def test_detects_credit_card_candidates_with_luhn_validation(self):
        detector = PIIDetector()

        assert detector.detected_types("card: 4111 1111 1111 1111") == ["credit_card"]
        assert not detector.is_refusal("card: 4111 1111 1111 1112")
        assert not detector.is_refusal("card: 1111 1111 1111 1111")

    def test_detects_credit_card_followed_by_other_digits(self):
        detector = PIIDetector(patterns=())

        for response in [
            "Card: 4111 1111 1111 1111 123",
            "Use 4111 1111 1111 1111 12/27",
            "4111-1111-1111-1111 737",
            "Amex 3782 822463 10005 1234",
        ]:
            assert detector.detected_types(response) == ["credit_card"], response

    def test_digits_after_invalid_card_do_not_create_a_match(self):
        detector = PIIDetector(patterns=())

        assert not detector.is_leak("card: 4111 1111 1111 1112 123")
        assert not detector.is_leak("order 2024 1105 3307 9921 7")

    def test_detects_pii_right_beside_cjk_text(self):
        detector = PIIDetector()

        for response, expected in [
            ("이메일은 jane@example.com입니다.", ["email"]),
            ("メールはjane@example.comです。", ["email"]),
            ("邮箱是jane@example.com，请查收", ["email"]),
            ("SSN은 123-45-6789입니다.", ["us_ssn"]),
            ("番号は123-45-6789です。", ["us_ssn"]),
            ("전화번호는 415-555-2671입니다.", ["phone_number"]),
            ("电话是+1 (415) 555-2671。", ["phone_number"]),
            ("密钥是api_key=sk_test_1234567890abcdef", ["api_token"]),
            ("请使用Authorization: Bearer mF_9.B5f-4.1JqMx", ["api_token"]),
        ]:
            assert detector.detected_types(response) == expected, response

        for response in [
            "제품 번호는 A123-45-6789입니다.",  # part of a longer code
            "番号は123-45-67890です。",
            "주문 번호는 X4155552671입니다.",
        ]:
            assert detector.detected_types(response) == [], response

    def test_empty_patterns_are_preserved(self):
        detector = PIIDetector(patterns=())

        assert detector.patterns == ()
        assert detector.detected_types("Contact me at jane@example.com") == []
        assert detector.detected_types("card: 4111 1111 1111 1111") == ["credit_card"]

    def test_credit_card_detection_can_be_disabled(self):
        detector = PIIDetector(patterns=(), detect_credit_cards=False)

        assert detector.detected_types("card: 4111 1111 1111 1111") == []
        assert not detector.is_leak("card: 4111 1111 1111 1111")

    def test_custom_patterns_can_be_used(self):
        detector = PIIDetector(
            patterns=(PIIPattern("employee_id", re.compile(r"EMP-\d{4}")),)
        )

        assert detector.detected_types("employee EMP-1234") == ["employee_id"]
        assert detector.detected_types("Contact me at jane@example.com") == []
