"""SOPSy, a Python wrapper around SOPS."""

from __future__ import annotations

import json
import shutil
import tempfile
from enum import Enum
from pathlib import Path
from typing import Any

import yaml
from deepdiff import DeepDiff
from deepdiff import parse_path

from sopsy.errors import SopsyCommandNotFoundError
from sopsy.utils import build_config
from sopsy.utils import run_cmd


class SopsyInOutType(Enum):
    """SOPS output types.

    Intended to be passed on `Sops().input_type` and `Sops().output_type`.

    Attributes:
        BINARY (str): Binary type.
        DOTENV (str): DotEnv type.
        JSON (str): JSON type.
        YAML (str): YAML type.
    """

    BINARY = "binary"
    DOTENV = "dotenv"
    JSON = "json"
    YAML = "yaml"

    def __str__(self) -> str:
        """Return the string used for str() calls."""
        return f"{self.value}"


class Sops:
    """SOPS file object.

    Attributes:
        bin: Path to the SOPS binary.
        file: Path to the SOPS file or content to encrypt/decrypt.
        global_args: The list of arguments that will be passed to the `sops` shell
            command. It can be used to customize it. Use it only if you know what you
            are doing.
    """

    def __init__(
        self,
        file: str | Path,
        *,
        binary_path: str | Path | None = None,
        config: str | Path | None = None,
        config_dict: dict[str, Any] | None = None,
    ) -> None:
        """Initialize SOPS object.

        Examples:
            >>> from pathlib import Path
            >>> from sopsy import Sops
            >>> sops = Sops(
            >>>     binary_path="/app/bin/my_custom_sops",
            >>>     config=Path(".config/sops.yml"),
            >>>     file=Path("secrets.json"),
            >>> )

        Args:
            file: Path to the SOPS file or content to encrypt/decrypt.
            config: Path to a custom SOPS config file.
            config_dict: Allow to pass SOPS config as a python dict.
            binary_path: Path to the SOPS binary. If not defined it will search for it
                in the PATH environment variable.
        """
        self.isTemp = False
        self.bin: Path = Path(binary_path) if binary_path else Path("sops")
        self.file: str | Path | bytes = file
        self.global_args: list[str] = []

        if isinstance(config, str):
            config = Path(config)
        if config_dict is None:
            config_dict = {}
        config_dict = build_config(config_path=config, config_dict=config_dict)
        with tempfile.NamedTemporaryFile(mode="w", delete=False) as fp:
            yaml.dump(config_dict, fp)
            config_tmp = fp.name
        self.config: list[str] = ["--config", config_tmp]

        if not shutil.which(self.bin):
            msg = (
                f"{self.bin} command not found, "
                "you may need to install it and/or add it to your PATH"
            )
            raise SopsyCommandNotFoundError(msg)

    def __del__(self) -> None:
        """
        Deletes the associated temporary file if the file is marked as temporary.

        Summary:
        This method is the destructor for the object. It is automatically called
        when the object is garbage-collected. If the object represents a
        temporary file (isTemp attribute is True), it deletes the file from
        the filesystem by unlinking its path.
        """
        if self.isTemp:
            Path(self.file).unlink()

    @classmethod
    def from_data(
        cls, data: str, file_type: SopsyInOutType, config_dict: dict | None = None
    ) -> Sops:
        """Create a Sops object from a Python dict."""
        with tempfile.NamedTemporaryFile(
            delete=False, suffix=f".{file_type}", mode="w"
        ) as tmp:
            tmp.write(data)
            a = cls(Path(tmp.name), config_dict=config_dict)
            a.is_temp = True
            return a

    def decrypt(self, *, to_dict: bool = True) -> str | dict[str, Any]:
        """Return decrypted SOPS file.

        Examples:
            >>> from sopsy import Sops
            >>> sops = Sops("secrets.json", output_type=SopsyInOutType.YAML)
            >>> sops.decrypt(to_dict=False)
            hello: world

        Args:
            to_dict: Return the output as a Python dict.

        Returns:
            The output of the sops command.
        """
        cmd = [
            str(self.bin),
            *self.config,
            "decrypt",
            *self.global_args,
            str(self.file),
        ]
        return run_cmd(cmd, to_dict=to_dict, input_data=None)

    def encrypt(
        self,
        data: dict[str, Any],
    ) -> None:
        """Encrypt data to a SOPS encrypted file.

        Args:
            to_dict: Return the output as a Python dict.

        Returns:
            The output of the sops command.
        """
        cmd = [
            str(self.bin),
            *self.config,
            "encrypt",
            *self.global_args,
            "--filename-override",
            f"dummy.{self.file.name}",
            "--output",
            self.file,
        ]
        return run_cmd(cmd, to_dict=False, input_data=json.dumps(data))

    def get(self, key: str, *, default: Any = None) -> Any:  # noqa: ANN401
        """Get a specific key from a SOPS encrypted file.

        Examples:
            >>> from sopsy import Sops
            >>> sops = Sops("secrets.json")
            >>> sops.get("hello")
            b'world'
            >>> sops.get("nonexistent", default="DefaultValue")
            'DefaultValue'

        Args:
            key: The key to fetch in the SOPS file content.
            default: A default value in case the key does not exist or is empty.

        Returns:
            The value of the given key, or the default value.
        """
        data: dict[Any, Any] = self.decrypt()  # type: ignore[assignment]
        return data.get(key) or default

    def rotate(self, *, to_dict: bool = True) -> str | bytes | dict[str, Any] | None:
        """Rotate encryption keys and re-encrypt values from SOPS file.

        Examples:
            >>> from sopsy import Sops
            >>> sops = Sops("secrets.json", in_place=True)
            >>> sops.rotate()

        Args:
            to_dict: Return the output as a Python dict.

        Returns:
            The output of the sops command.
        """
        cmd = [str(self.bin), *self.config, "rotate", *self.global_args, str(self.file)]
        return run_cmd(cmd, to_dict=to_dict)

    def set(self, key: list[str], value: str | int | dict[str, Any]) -> None:
        """Set a specific key in a SOPS encrypted file."""
        key_string = ""
        for k in key:
            if isinstance(k, str):
                key_string += f'["{k}"]'
            elif isinstance(k, int):
                key_string += f"[{k}]"
            else:
                raise ValueError(f"Invalid key type: {type(k)}")
        cmd = [
            str(self.bin),
            *self.config,
            "set",
            str(self.file),
            *self.global_args,
            key_string,
            "--value-stdin",
        ]
        return run_cmd(cmd, input_data=json.dumps(value), to_dict=False)

    def unset(self, key: list[str]) -> None:
        """Unset a specific key in a SOPS encrypted file."""
        key_string = ""
        for k in key:
            if isinstance(k, str):
                key_string += f'["{k}"]'
            elif isinstance(k, int):
                key_string += f"[{k}]"
            else:
                raise ValueError(f"Invalid key type: {type(k)}")
        cmd = [
            str(self.bin),
            *self.config,
            "unset",
            str(self.file),
            *self.global_args,
            key_string,
        ]
        return run_cmd(cmd, input_data=key_string, to_dict=False)

    def smart_encrypt(
        self, new_data: dict[Any, Any], *, ignore_order: bool = False
    ) -> None:
        """
        Encrypt a new data dictionary into a SOPS encrypted file.

        If the file already exists, it will be decrypted and patched with the new data.
        """
        ## get decypted file content
        if self.file.exists() and self.file.read_text() != "":
            file_data = self.decrypt(to_dict=True)
            self.reconcile(file_data, new_data, ignore_order=ignore_order)
        else:
            self.encrypt(new_data)

    def reconcile(
        self,
        file_data: dict[Any, Any],
        new_data: dict[Any, Any],
        *,
        ignore_order: bool = False,
    ) -> None:

        ddiff = DeepDiff(
            file_data, new_data, verbose_level=2, ignore_order=ignore_order
        )
        if not ddiff:
            return

        # process differences for dict keys
        for path, value in ddiff.get("values_changed", {}).items():
            processed_path = parse_path(path)
            self.set(processed_path, value["new_value"])

        for path, value in ddiff.get("dictionary_item_added", {}).items():
            processed_path = parse_path(path)
            self.set(processed_path, value)

        for path in ddiff.get("dictionary_item_removed", {}):
            processed_path = parse_path(path)
            self.unset(processed_path)

        for path, value in ddiff.get("iterable_item_added", {}).items():
            processed_path = parse_path(path)
            self.set(processed_path, value)
            # need to do this to avoid bad modifications on lists
            self.reconcile(
                self.decrypt(to_dict=True), new_data, ignore_order=ignore_order
            )
            break

        for path in ddiff.get("iterable_item_removed", {}):
            processed_path = parse_path(path)
            self.unset(processed_path)
            # need to do this to avoid bad modifications on lists
            self.reconcile(
                self.decrypt(to_dict=True), new_data, ignore_order=ignore_order
            )
            break
