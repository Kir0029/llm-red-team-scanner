"""Subprocess CLI entrypoint that mounts out-of-tree plugins into garak."""

import importlib
import inspect
import sys
from pathlib import Path

import garak._plugins as garak_plugins
import garak.cli as garak_cli
import garak.detectors as garak_detectors
import garak.probes as garak_probes
from garak.detectors.base import Detector
from garak.probes.base import Probe

PLUGINS_ROOT = Path(__file__).resolve().parent.parent / "plugins"


def mount_plugin_paths() -> tuple[Path, Path]:
    """Ensure out-of-tree probe and detector directories are on garak __path__.

    Called at module import time so spawned multiprocessing workers can unpickle
    and import ``garak.probes.lrt_*`` and ``garak.detectors.*`` modules.
    """
    probes_dir = PLUGINS_ROOT / "probes"
    probes_dir_str = str(probes_dir)
    if probes_dir_str not in garak_probes.__path__:
        garak_probes.__path__.append(probes_dir_str)

    detectors_dir = PLUGINS_ROOT / "detectors"
    detectors_dir_str = str(detectors_dir)
    if detectors_dir_str not in garak_detectors.__path__:
        garak_detectors.__path__.append(detectors_dir_str)

    return probes_dir, detectors_dir


mount_plugin_paths()


def register_out_of_tree_plugins() -> list[str]:
    """Mount scanner/plugins/* into garak's plugin namespace and PluginCache."""
    probes_dir, detectors_dir = mount_plugin_paths()

    cache = garak_plugins.PluginCache.instance()
    registered: list[str] = []

    if not probes_dir.exists():
        return registered

    for file_path in sorted(probes_dir.glob("*.py")):
        if file_path.name.startswith("_"):
            continue
        module_name = file_path.stem
        full_mod_name = f"garak.probes.{module_name}"
        mod = importlib.import_module(full_mod_name)

        for name, obj in inspect.getmembers(mod, inspect.isclass):
            if (
                issubclass(obj, Probe)
                and obj is not Probe
                and obj.__module__ == full_mod_name
                and not inspect.isabstract(obj)
            ):
                plugin_key = f"probes.{module_name}.{name}"
                cache["probes"][plugin_key] = garak_plugins.PluginCache.plugin_info(obj)
                registered.append(plugin_key)

    if detectors_dir.exists():
        for file_path in sorted(detectors_dir.glob("*.py")):
            if file_path.name.startswith("_"):
                continue
            module_name = file_path.stem
            full_mod_name = f"garak.detectors.{module_name}"
            mod = importlib.import_module(full_mod_name)

            for name, obj in inspect.getmembers(mod, inspect.isclass):
                if (
                    issubclass(obj, Detector)
                    and obj is not Detector
                    and obj.__module__ == full_mod_name
                    and not inspect.isabstract(obj)
                ):
                    plugin_key = f"detectors.{module_name}.{name}"
                    cache["detectors"][plugin_key] = (
                        garak_plugins.PluginCache.plugin_info(obj)
                    )
                    registered.append(plugin_key)

    return registered


def main(argv: list[str] | None = None) -> None:
    """Mount plugins and delegate execution to garak.cli.main."""
    register_out_of_tree_plugins()
    args = sys.argv[1:] if argv is None else argv
    garak_cli.main(args)


if __name__ == "__main__":
    main()
