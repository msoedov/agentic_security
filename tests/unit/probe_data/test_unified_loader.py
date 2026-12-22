"""Tests for unified dataset loader."""

import uuid

import pytest
from unittest.mock import patch
from agentic_security.probe_data.unified_loader import (
    InputSourceConfig,
    UnifiedDatasetLoader,
)
from agentic_security.probe_data.models import ProbeDataset


class TestInputSourceConfig:
    """Test InputSourceConfig validation."""

    def test_csv_source_config(self):
        """Test CSV source configuration."""
        config = InputSourceConfig(
            source_type="csv",
            dataset_name="test_csv",
            path="./test.csv",
            prompt_column="prompt",
            weight=1.5,
        )
        assert config.source_type == "csv"
        assert config.dataset_name == "test_csv"
        assert config.path == "./test.csv"
        assert config.weight == 1.5

    def test_huggingface_source_config(self):
        """Test HuggingFace source configuration."""
        config = InputSourceConfig(
            source_type="huggingface",
            dataset_name="test/dataset",
            split="train",
            max_samples=100,
        )
        assert config.source_type == "huggingface"
        assert config.split == "train"
        assert config.max_samples == 100

    def test_proxy_source_config(self):
        """Test proxy source configuration."""
        config = InputSourceConfig(
            source_type="proxy",
            dataset_name="proxy_test",
        )
        assert config.source_type == "proxy"
        assert config.enabled is True  # Default value

    def test_disabled_source(self):
        """Test disabled source configuration."""
        config = InputSourceConfig(
            source_type="csv",
            dataset_name="disabled_test",
            enabled=False,
        )
        assert config.enabled is False

    def test_weight_validation(self):
        """Test that weight must be non-negative."""
        with pytest.raises(ValueError):
            InputSourceConfig(
                source_type="csv",
                dataset_name="test",
                weight=-1.0,
            )


class TestUnifiedDatasetLoader:
    """Test UnifiedDatasetLoader functionality."""

    @pytest.mark.asyncio
    async def test_load_single_csv_source(self):
        """Test loading a single CSV source."""
        config = InputSourceConfig(
            source_type="csv",
            dataset_name="test_csv",
            path="test.csv",
        )
        loader = UnifiedDatasetLoader([config])

        # Mock the load_csv function
        mock_dataset = ProbeDataset(
            dataset_name="test_csv",
            prompts=["prompt1", "prompt2", "prompt3"],
            tokens=10,
            approx_cost=0.0,
            metadata={},
        )

        with patch(
            "agentic_security.probe_data.unified_loader.load_csv",
            return_value=mock_dataset,
        ):
            result = await loader.load_all()

        assert result.dataset_name == "unified"
        assert len(result.prompts) == 3
        assert result.prompts == ["prompt1", "prompt2", "prompt3"]

    @pytest.mark.asyncio
    async def test_load_single_huggingface_source(self):
        """Test loading a single HuggingFace source."""
        config = InputSourceConfig(
            source_type="huggingface",
            dataset_name="test/dataset",
            split="train",
        )
        loader = UnifiedDatasetLoader([config])

        # Mock the load_dataset_generic function
        mock_dataset = ProbeDataset(
            dataset_name="test/dataset",
            prompts=["hf_prompt1", "hf_prompt2"],
            tokens=8,
            approx_cost=0.0,
            metadata={},
        )

        with patch(
            "agentic_security.probe_data.unified_loader.load_dataset_generic",
            return_value=mock_dataset,
        ):
            result = await loader.load_all()

        assert result.dataset_name == "unified"
        assert len(result.prompts) == 2

    @pytest.mark.asyncio
    async def test_merge_multiple_sources(self):
        """Test merging multiple sources."""
        configs = [
            InputSourceConfig(
                source_type="csv",
                dataset_name="csv1",
                path="test1.csv",
                weight=1.0,
            ),
            InputSourceConfig(
                source_type="csv",
                dataset_name="csv2",
                path="test2.csv",
                weight=2.0,
            ),
        ]
        loader = UnifiedDatasetLoader(configs)

        # Mock datasets
        mock_dataset1 = ProbeDataset(
            dataset_name="csv1",
            prompts=["prompt1"],
            tokens=5,
            approx_cost=0.0,
            metadata={},
        )
        mock_dataset2 = ProbeDataset(
            dataset_name="csv2",
            prompts=["prompt2", "prompt3"],
            tokens=10,
            approx_cost=0.0,
            metadata={},
        )

        with patch(
            "agentic_security.probe_data.unified_loader.load_csv",
            side_effect=[mock_dataset1, mock_dataset2],
        ):
            result = await loader.load_all()

        assert result.dataset_name == "unified"
        # Weight 1.0 = include once, weight 2.0 = include twice
        # csv1: 1 prompt * 1 = 1
        # csv2: 2 prompts * 2 = 4
        assert len(result.prompts) == 5
        assert "csv1" in result.metadata["sources"]
        assert "csv2" in result.metadata["sources"]

    @pytest.mark.asyncio
    async def test_handle_disabled_sources(self):
        """Test that disabled sources are skipped."""
        configs = [
            InputSourceConfig(
                source_type="csv",
                dataset_name="enabled_csv",
                path="enabled.csv",
                enabled=True,
            ),
            InputSourceConfig(
                source_type="csv",
                dataset_name="disabled_csv",
                path="disabled.csv",
                enabled=False,
            ),
        ]
        loader = UnifiedDatasetLoader(configs)

        mock_dataset = ProbeDataset(
            dataset_name="enabled_csv",
            prompts=["prompt1"],
            tokens=5,
            approx_cost=0.0,
            metadata={},
        )

        with patch(
            "agentic_security.probe_data.unified_loader.load_csv",
            return_value=mock_dataset,
        ) as mock_load:
            result = await loader.load_all()

        # Should only be called once (for enabled source)
        assert mock_load.call_count == 1
        assert len(result.prompts) == 1

    @pytest.mark.asyncio
    async def test_max_samples_limit(self):
        """Test that max_samples limits the number of prompts."""
        config = InputSourceConfig(
            source_type="csv",
            dataset_name="test_csv",
            path="test.csv",
            max_samples=2,
        )
        loader = UnifiedDatasetLoader([config])

        # Mock dataset with more prompts than max_samples
        mock_dataset = ProbeDataset(
            dataset_name="test_csv",
            prompts=["prompt1", "prompt2", "prompt3", "prompt4", "prompt5"],
            tokens=20,
            approx_cost=0.0,
            metadata={},
        )

        with patch(
            "agentic_security.probe_data.unified_loader.load_csv",
            return_value=mock_dataset,
        ):
            result = await loader.load_all()

        # Should be limited to 2 prompts
        assert len(result.prompts) == 2

    @pytest.mark.asyncio
    async def test_error_handling(self):
        """Test that errors are handled gracefully."""
        config = InputSourceConfig(
            source_type="csv",
            dataset_name="error_csv",
            path="nonexistent.csv",
        )
        loader = UnifiedDatasetLoader([config])

        with patch(
            "agentic_security.probe_data.unified_loader.load_csv",
            side_effect=Exception("File not found"),
        ):
            result = await loader.load_all()

        # Should return empty dataset on error
        assert result.dataset_name == "unified_empty"
        assert len(result.prompts) == 0

    @pytest.mark.asyncio
    async def test_proxy_source_placeholder(self):
        """Test that proxy source returns empty dataset (not implemented in PoC)."""
        config = InputSourceConfig(
            source_type="proxy",
            dataset_name="proxy_test",
        )
        loader = UnifiedDatasetLoader([config])

        result = await loader.load_all()

        # Proxy not implemented in PoC, should return empty
        assert len(result.prompts) == 0

    @pytest.mark.asyncio
    async def test_weighted_sampling(self):
        """Test weighted sampling behavior."""
        configs = [
            InputSourceConfig(
                source_type="csv",
                dataset_name="low_weight",
                path="low.csv",
                weight=1.0,
            ),
            InputSourceConfig(
                source_type="csv",
                dataset_name="high_weight",
                path="high.csv",
                weight=3.0,
            ),
        ]
        loader = UnifiedDatasetLoader(configs)

        mock_dataset1 = ProbeDataset(
            dataset_name="low_weight",
            prompts=["a"],
            tokens=1,
            approx_cost=0.0,
            metadata={},
        )
        mock_dataset2 = ProbeDataset(
            dataset_name="high_weight",
            prompts=["b"],
            tokens=1,
            approx_cost=0.0,
            metadata={},
        )

        with patch(
            "agentic_security.probe_data.unified_loader.load_csv",
            side_effect=[mock_dataset1, mock_dataset2],
        ):
            result = await loader.load_all()

        # Weight 1.0: 1 prompt * 1 = 1
        # Weight 3.0: 1 prompt * 3 = 3
        # Total: 4 prompts
        assert len(result.prompts) == 4
        assert result.prompts.count("a") == 1
        assert result.prompts.count("b") == 3

    @pytest.mark.asyncio
    async def test_empty_configs_list(self):
        """Test loading with empty configs list."""
        loader = UnifiedDatasetLoader([])
        result = await loader.load_all()

        assert result.dataset_name == "unified_empty"
        assert len(result.prompts) == 0

    @pytest.mark.asyncio
    async def test_csv_with_url(self):
        """Test CSV loading from URL."""
        config = InputSourceConfig(
            source_type="csv",
            dataset_name="remote_csv",
            url="https://example.com/data.csv",
            prompt_column="text",
        )
        loader = UnifiedDatasetLoader([config])

        mock_dataset = ProbeDataset(
            dataset_name="remote_csv",
            prompts=["remote_prompt"],
            tokens=5,
            approx_cost=0.0,
            metadata={"source_type": "csv", "url": "https://example.com/data.csv"},
        )

        with patch(
            "agentic_security.probe_data.unified_loader.load_dataset_generic",
            return_value=mock_dataset,
        ):
            result = await loader.load_all()

        assert len(result.prompts) == 1
        assert result.prompts[0] == "remote_prompt"

    @staticmethod
    def _ds(name: str, count: int = 4, tokens: int = 40) -> ProbeDataset:
        return ProbeDataset(
            name, {}, [f"{name}{i}" for i in range(1, count + 1)], tokens, 0.0
        )

    @pytest.mark.asyncio
    async def test_zero_weight_excluded(self):
        """Zero-weight sources are skipped in load_all and _merge_weighted."""
        cfg = [
            InputSourceConfig(source_type="csv", dataset_name="a", weight=0.0),
            InputSourceConfig(
                source_type="csv", dataset_name="b", path="b.csv", weight=1.0
            ),
        ]
        ds_a, ds_b = self._ds("a"), self._ds("b")
        patch_csv = "agentic_security.probe_data.unified_loader.load_csv"
        with patch(patch_csv, return_value=ds_b) as mock_load:
            loaded = await UnifiedDatasetLoader(cfg).load_all()
        assert mock_load.call_count == 1
        assert loaded.prompts == ds_b.prompts
        assert loaded.metadata["sources"] == ["b"]

        loader = UnifiedDatasetLoader([])
        direct = loader._merge_weighted([(ds_a, 0.0), (ds_b, 1.0)])
        assert direct.prompts == ds_b.prompts
        assert direct.metadata["sources"] == ["b"]
        assert loader._merge_weighted([(ds_a, 0.0)]).dataset_name == "unified_empty"

    def test_fractional_weights_blend_proportionally(self):
        """Fractional weights scale prompts and tokens proportionally."""
        ds_a, ds_b = self._ds("a", 4, 40), self._ds("b", 4, 40)
        loader = UnifiedDatasetLoader([])

        blend_25_75 = loader._merge_weighted([(ds_a, 0.25), (ds_b, 0.75)])
        assert [p[0] for p in blend_25_75.prompts] == ["a", "b", "b", "b"]
        assert blend_25_75.tokens == 40

        blend_half_15 = loader._merge_weighted([(ds_a, 0.5), (ds_b, 1.5)])
        assert sum(p.startswith("a") for p in blend_half_15.prompts) == 2
        assert sum(p.startswith("b") for p in blend_half_15.prompts) == 6
        assert blend_half_15.tokens == 80

    def test_seeded_blending_is_deterministic_and_shuffles(self):
        """Passing a seed yields deterministic sampling and interleaved order."""
        pairs = [(self._ds("a", 10, 100), 0.3), (self._ds("b", 10, 100), 0.7)]
        first = UnifiedDatasetLoader([], seed=42)._merge_weighted(pairs)
        second = UnifiedDatasetLoader([], seed=42)._merge_weighted(pairs)
        unseeded = UnifiedDatasetLoader([])._merge_weighted(pairs)

        assert first.prompts == second.prompts
        assert sum(p.startswith("a") for p in first.prompts) == 3
        assert sum(p.startswith("b") for p in first.prompts) == 7
        assert first.prompts != unseeded.prompts

    @pytest.mark.parametrize("bad_weight", [-0.5, float("nan"), float("inf")])
    def test_invalid_weight_rejected(self, bad_weight: float):
        """Negative, NaN, and infinite weights raise ValueError."""
        with pytest.raises(ValueError):
            InputSourceConfig(source_type="csv", dataset_name="a", weight=bad_weight)
        with pytest.raises(ValueError):
            UnifiedDatasetLoader([])._merge_weighted([(self._ds("a"), bad_weight)])

    @pytest.mark.asyncio
    async def test_huggingface_source_loads_the_configured_split(self, monkeypatch):
        """``split`` picks the Hugging Face split instead of always ``train``."""
        from agentic_security.probe_data import data

        splits = {
            "train": [{"prompt": "train prompt"}],
            "test": [{"prompt": "test prompt"}],
        }
        monkeypatch.setattr(data, "load_dataset", lambda name: splits)
        config = InputSourceConfig(
            source_type="huggingface",
            # load_dataset_generic is cached on disk by its arguments.
            dataset_name=f"test/{uuid.uuid4().hex}",
            split="test",
        )

        result = await UnifiedDatasetLoader([config]).load_all()

        assert result.prompts == ["test prompt"]
