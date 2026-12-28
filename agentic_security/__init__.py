from agentic_security.cache_config import ensure_cache_dir

# Lazy: the CLI's report, guide and setup must not load the scanner.
lazy from agentic_security.lib import SecurityScanner

__all__ = ["SecurityScanner", "ensure_cache_dir"]
