"""SOPSy Tests."""

import json
import os
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path
from typing import Any
from typing import NoReturn

import pytest
import yaml

from sopsy import errors
from sopsy import sopsy
from sopsy import utils

os.environ["SOPS_AGE_KEY"] = (
    "AGE-SECRET-KEY-1PZK567WHQ5DPQ9MZZCXAFSYHETZ9J59YTAKXD6CDWEPHVKG8LXHSZPDFN8"
)
os.environ["SOPS_AGE_RECIPIENTS"] = (
    "age13q0ur562d70500mmsnxlhnmpu0cemanf9muk7tyeum0r88gnfa2scrus0l"
)
PLAIN_DATA = {"hello": "world"}
SECRET_YAML = r"""hello: ENC[AES256_GCM,data:yPLskFo=,iv:9UE/ZnohaTLw8CM0LUJLpHvauXqMK1elqlFx/P8NdqU=,tag:jcHJo4pVgIAH5Jv+k8MlSg==,type:str]
sops:
    kms: []
    gcp_kms: []
    azure_kv: []
    hc_vault: []
    age:
        - recipient: age13q0ur562d70500mmsnxlhnmpu0cemanf9muk7tyeum0r88gnfa2scrus0l
          enc: |
            -----BEGIN AGE ENCRYPTED FILE-----
            YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBRaU9Udk51bjgybWFiRTRT
            SjN6L0VWdSt2Um9OdTduUjloRFU5SEVPVm5VCkU1WjY2aENzUThqbDhMZmtnYkpF
            aVRWZ0xOcUpRazgxTlptSmVCampYQm8KLS0tIHhscW54V1lLbzBQNnB5Qis4azN2
            d1FkS2cwRjFxYVA5TzNmVWNMWWlrTFUKD5fedKDEsPWRpX01yIQjlfNpeEIGsxZc
            MJ/OGuLGnlKhXdm+mLKamAflyCAbUiX24V6EO+iRRCv2FgLZEWI3EQ==
            -----END AGE ENCRYPTED FILE-----
    lastmodified: "2024-10-10T19:35:47Z"
    mac: ENC[AES256_GCM,data:/kQOC8l4R6Tcu8N6QrBIf/9VjUdqkue7ZbLVmeKZbWv37j1kAe57AV8ets23d6smTFdBHElNRweq5bNp13wpwC/BdHakK/H3Kf1/CqI7gkbZ8Xouh+EpU432IC4Ozy4AK8HYHE8jqyNZbSwchGEX2TgoZr0AvmG8wF/ot27hdMg=,iv:OaDRqiHrDMsmFEMEh2miOOZrBmSpiYAlEIQEkMw68b0=,tag:BvtEbi7Xfa1yYJeFeuOkng==,type:str]
    pgp: []
    unencrypted_suffix: _unencrypted
    version: 3.9.1
"""  # noqa: E501, S105
SECRET_JSON = r"""{
	"hello": "ENC[AES256_GCM,data:+QKTxfo=,iv:2h3rGwu4OZrJ/5JUlDxQXoN8iMOplViUnvC3lASRJ1g=,tag:413/HvDtt5IDBXpxNqxPaQ==,type:str]",
	"sops": {
		"kms": null,
		"gcp_kms": null,
		"azure_kv": null,
		"hc_vault": null,
		"age": [
			{
				"recipient": "age13q0ur562d70500mmsnxlhnmpu0cemanf9muk7tyeum0r88gnfa2scrus0l",
				"enc": "-----BEGIN AGE ENCRYPTED FILE-----\nYWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSA3VkxSaW5JcE1WTWNEL1lH\nMzhJdjIxUWRvVUhvU3laT2lIeitNYSsza0hNCk1NZGN1cndmbmRTc0RRYkhQdkhI\nM3hNRFNhaVlyZE9lem11Ny9mL0lTZnMKLS0tIGNzS1ZLeDJrYlEwRzNiY1hYN3I2\nS3ZuNWNNdVRmTGFqOUlGZVFhclJxZnMKc8jVhERNU0EHh81J16ssU/N9waH7b8wc\nWK2DseZRZV0RFFf9quX5goXFHsrqRRaCfj9PBPLe47e/V6Z92K2oYg==\n-----END AGE ENCRYPTED FILE-----\n"
			}
		],
		"lastmodified": "2024-10-10T19:34:48Z",
		"mac": "ENC[AES256_GCM,data:jeFnmk2kTUJxyzYyzpqQTIn1uqmIsttL5lHhTm7YWXNfXZY+gBUQb8SqDdEVtepGQHoGy4XF3/pRsINHK7AzGPTtYR4JhQPPNrVOU03myiMvIN+xG2GMxRZH5SGxwu+e6h1GVhIM3wBGu+Biul5rBWPkNGE+RT5vOzeEfqENPfg=,iv:yJ5eoMr9oQ1fIaDUYaNVGQ9zVF2HJfCpqgsHO1943LY=,tag:gvJWJLPSiz7Kqt2otvmCUQ==,type:str]",
		"pgp": null,
		"unencrypted_suffix": "_unencrypted",
		"version": "3.9.1"
	}
}
"""  # noqa: E501, S105


def test_get_dict_from_json() -> None:
    """Test utils.get_dict function with JSON input."""
    result = utils.get_dict(b'{"hello":"world"}')
    assert result == {"hello": "world"}


def test_get_dict_from_yaml() -> None:
    """Test utils.get_dict function with YAML input."""
    result = utils.get_dict(b"hello: world")
    assert result == {"hello": "world"}


def test_get_dict_bad_content_json(tmp_path: Path) -> None:
    """Test utils.get_dict function with unsupported input content type."""
    bad_content = '{"i am":"not good":"json content"}'
    bad_file = tmp_path / "hello.sh"
    _ = bad_file.write_text(bad_content)
    with pytest.raises(errors.SopsyUnparsableOutpoutTypeError):
        _ = utils.get_dict(bad_file.read_bytes())


def test_get_dict_bad_content_yaml(tmp_path: Path) -> None:
    """Test utils.get_dict function with unsupported input content type."""
    bad_content = "echo 'hello world'\n---\nhello: world\n"
    bad_file = tmp_path / "hello.sh"
    _ = bad_file.write_text(bad_content)
    with pytest.raises(errors.SopsyUnparsableOutpoutTypeError):
        _ = utils.get_dict(bad_file.read_bytes())


def test_run_cmd_to_inplace(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test utils.run_cmd function with inplace argument."""
    monkeypatch.setattr(subprocess, "run", _mock_subprocess_run)
    result = utils.run_cmd(["-i"], to_dict=False)
    assert result is None


def test_run_cmd_to_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test utils.run_cmd function to bytes."""
    monkeypatch.setattr(subprocess, "run", _mock_subprocess_run)
    result = utils.run_cmd([], to_dict=False)
    assert result == b'{"hello": "world"}'


def test_run_cmd_to_dict(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test utils.run_cmd function to dict."""
    monkeypatch.setattr(subprocess, "run", _mock_subprocess_run)
    result = utils.run_cmd([], to_dict=True)
    assert result == {"hello": "world"}


def test_run_cmd_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test utils.run_cmd function failing."""
    monkeypatch.setattr(subprocess, "run", _mock_subprocess_run_fail)
    with pytest.raises(errors.SopsyCommandFailedError):
        _ = utils.run_cmd([], to_dict=True)


def test_find_sops_config_default(tmp_path: Path) -> None:
    """Test utils.find_sops_config function without argument."""
    os.chdir(tmp_path)
    sops_config = tmp_path / ".sops.yaml"
    _ = sops_config.write_text("hello: world")
    result = utils.find_sops_config()
    assert sops_config == result


def test_find_sops_config_default_in_parent_dir(tmp_path: Path) -> None:
    """Test utils.find_sops_config function with default file in parent directory."""
    sops_config = tmp_path / ".sops.yaml"
    _ = sops_config.write_text("hello: world")
    sub_dir = tmp_path / "hello_world"
    sub_dir.mkdir()
    os.chdir(sub_dir)
    result = utils.find_sops_config()
    assert sops_config == result


def test_find_sops_config_custom_absolute(tmp_path: Path) -> None:
    """Test utils.find_sops_config function with custom filename."""
    os.chdir(tmp_path)
    custom_filename = Path("hello.yml")
    sops_config = tmp_path / custom_filename
    _ = sops_config.write_text("hello: world")
    result = utils.find_sops_config(config_path=custom_filename)
    assert sops_config == result


def test_find_sops_config_custom_relative(tmp_path: Path) -> None:
    """Test utils.find_sops_config function with custom filename."""
    os.chdir(tmp_path)
    custom_filename = Path("hello.yml")
    sops_config = tmp_path / custom_filename
    _ = sops_config.write_text("hello: world")
    result = utils.find_sops_config(config_path=custom_filename)
    assert sops_config == result


def test_find_sops_config_custom_in_sub_dir_absolute(tmp_path: Path) -> None:
    """Test utils.find_sops_config function in sub directory."""
    os.chdir(tmp_path)
    sub_dir = tmp_path / "hello_world"
    sub_dir.mkdir()
    sops_config = sub_dir / ".sops.yaml"
    _ = sops_config.write_text("hello: world")
    result = utils.find_sops_config(config_path=sops_config)
    assert sops_config == result


def test_find_sops_config_custom_in_sub_dir_relative(tmp_path: Path) -> None:
    """Test utils.find_sops_config function in sub directory."""
    os.chdir(tmp_path)
    sub_dir = tmp_path / "hello_world"
    sub_dir.mkdir()
    sops_config = sub_dir / ".sops.yaml"
    _ = sops_config.write_text("hello: world")
    result = utils.find_sops_config(config_path=sops_config.relative_to(tmp_path))
    assert sops_config == result


def test_find_sops_config_default_nonexistent() -> None:
    """Test utils.find_sops_config function with non existent default file."""
    result = utils.find_sops_config()
    assert None is result


def test_find_sops_config_custom_relative_nonexistent(tmp_path: Path) -> None:
    """Test utils.find_sops_config function with non existent relative custom file."""
    nonexistent = tmp_path / "hello.yml"
    with pytest.raises(errors.SopsyConfigNotFoundError):
        _ = utils.find_sops_config(nonexistent.relative_to(tmp_path))


def test_find_sops_config_custom_absolute_nonexistent(tmp_path: Path) -> None:
    """Test utils.find_sops_config function with non existent relative custom file."""
    nonexistent = tmp_path / "hello.yml"
    with pytest.raises(errors.SopsyConfigNotFoundError):
        _ = utils.find_sops_config(nonexistent)


def test_build_config(tmp_path: Path) -> None:
    """Test utils.build_config."""
    os.chdir(tmp_path)
    sops_config = tmp_path / ".sops.yaml"
    _ = sops_config.write_text(
        "key1: [world]\nkey2: {subkey1: hello}\nerase_me: please"
    )
    result = utils.build_config(
        config_path=None,
        config_dict={
            "key1": ["pytest"],
            "key2": {"subkey2": "world"},
            "newkey": "hello",
            "erase_me": "ok",
        },
    )
    assert result == {
        "key1": ["pytest", "world"],
        "key2": {"subkey1": "hello", "subkey2": "world"},
        "newkey": "hello",
        "erase_me": "ok",
    }


def test_sops_init(tmp_path: Path) -> None:
    """Test sops.Sops.__init__ function."""
    sops_file = tmp_path / "secret.json"
    _ = sops_file.write_text('{"hello":"world"}')
    s = sopsy.Sops(sops_file)
    assert s.file == sops_file


def test_sops_init_config(tmp_path: Path) -> None:
    """Test sops.Sops.__init__ function with config arg."""
    sops_config = tmp_path / "config.yml"
    _ = sops_config.write_text("config: value")
    sops_file = tmp_path / "secret.json"
    _ = sops_file.write_text('{"hello":"world"}')
    _ = sopsy.Sops(
        sops_file,
        config=str(sops_config),
    )


def test_sops_init_default_bin(tmp_path: Path) -> None:
    """Test sops.Sops.__init__ function with binary_path arg."""
    sops_file = tmp_path / "secret.json"
    _ = sops_file.write_text('{"hello":"world"}')
    s = sopsy.Sops(sops_file)
    assert s.bin.name == "sops"


def test_sops_init_custom_bin(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Test sops.Sops.__init__ function with binary_path arg."""
    sops_file = tmp_path / "secret.json"
    _ = sops_file.write_text('{"hello":"world"}')
    monkeypatch.setattr(shutil, "which", _return_sops_path)
    s = sopsy.Sops(sops_file, binary_path="/path/to/mysops")
    assert s.bin.name == "mysops"


def test_sops_not_found(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Test sops.Sops.__init__ function command not found."""
    sops_file = tmp_path / "secret.json"
    _ = sops_file.write_text('{"hello":"world"}')
    monkeypatch.setattr(shutil, "which", _not_return_sops_path)
    with pytest.raises(errors.SopsyCommandNotFoundError):
        _ = sopsy.Sops(sops_file)


def test_sops_decrypt_json(tmp_path: Path) -> None:
    """Test sops.Sops.decrypt with JSON data function."""
    sops_file = tmp_path / "secret.json"
    _ = sops_file.write_text(SECRET_JSON)
    d = sopsy.Sops(sops_file).decrypt()
    assert isinstance(d, dict)
    assert d == {"hello": "world"}


def test_sops_decrypt_yaml(tmp_path: Path) -> None:
    """Test sops.Sops.decrypt function with YAML data."""
    sops_file = tmp_path / "secret.yaml"
    _ = sops_file.write_text(SECRET_YAML)
    d = sopsy.Sops(sops_file).decrypt()
    assert isinstance(d, dict)
    assert d == {"hello": "world"}


def test_sops_encrypt_json(tmp_path: Path) -> None:
    """Test sops.Sops.encrypt function with JSON data."""
    sops_file = tmp_path / "secret.json"

    sopsy.Sops(sops_file).encrypt(PLAIN_DATA)
    e = json.loads(sops_file.read_text())
    assert isinstance(e, dict)
    assert "sops" in e
    assert "hello" in e
    assert e["hello"].startswith("ENC[")


def test_sops_encrypt_yaml(tmp_path: Path) -> None:
    """Test sops.Sops.encrypt function with YAML data."""
    sops_file = tmp_path / "secret.yaml"
    sopsy.Sops(sops_file).encrypt(PLAIN_DATA)
    e = yaml.safe_load(sops_file.read_text())
    assert isinstance(e, dict)
    assert "sops" in e
    assert "hello" in e
    assert e["hello"].startswith("ENC[")


def test_sops_rotate(tmp_path: Path) -> None:
    """Test sops.Sops.rotate function."""
    sops_file = tmp_path / "secret.json"
    _ = sops_file.write_text(SECRET_JSON)
    r = sopsy.Sops(sops_file).rotate()
    assert isinstance(r, dict)
    assert "sops" in r
    assert "hello" in r
    assert r["hello"].startswith("ENC[")


def test_sops_get(tmp_path: Path) -> None:
    """Test sops.Sops.get function."""
    sops_file = tmp_path / "secret.json"
    _ = sops_file.write_text(SECRET_JSON)
    g = sopsy.Sops(sops_file).get("hello")
    assert isinstance(g, str)
    assert g == "world"


def test_sops_get_none(tmp_path: Path) -> None:
    """Test sops.Sops.get function."""
    sops_file = tmp_path / "secret.json"
    _ = sops_file.write_text(SECRET_JSON)
    g = sopsy.Sops(sops_file).get("nonexistent")
    assert g is None


def test_sops_get_default(tmp_path: Path) -> None:
    """Test sops.Sops.get function."""
    sops_file = tmp_path / "secret.json"
    _ = sops_file.write_text(SECRET_JSON)
    g = sopsy.Sops(sops_file).get("nonexistent", default="hello")
    assert isinstance(g, str)
    assert g == "hello"


def test_sops_set_json(tmp_path: Path) -> None:
    """Test sops.Sops.set function."""
    sops_file = tmp_path / "secret.json"
    _ = sops_file.write_text(SECRET_JSON)
    sopsy.Sops(sops_file).set(["foo"], "bar")
    file_dict = utils.get_dict(sops_file.read_text())
    assert file_dict["foo"].startswith("ENC[")
    assert file_dict["hello"] == utils.get_dict(SECRET_JSON)["hello"]


def test_sops_set_yaml(tmp_path: Path) -> None:
    """Test sops.Sops.set function."""
    sops_file = tmp_path / "secret.yaml"
    _ = sops_file.write_text(SECRET_YAML)
    sopsy.Sops(sops_file).set(["foo"], "bar")
    file_dict = utils.get_dict(sops_file.read_text())
    assert file_dict["foo"].startswith("ENC[")
    assert file_dict["hello"] == utils.get_dict(SECRET_YAML)["hello"]


COMPLEX_DATA = {
    "simple_key": "simple_value",
    "another_key": "another_value",
    "list_values": ["item1", "item2", "item3", "item4", "item5", "item6"],
}


def test_smart_encrypt_no_file_exist(tmp_path: Path) -> None:
    """Test sops.Sops.smart_encrypt function."""
    sops_file = tmp_path / "secret.yaml"

    sops = sopsy.Sops(sops_file)

    sops.smart_encrypt(COMPLEX_DATA)
    assert sops_file.exists()

    e = utils.get_dict(sops_file.read_text())
    assert "sops" in e
    assert "simple_key" in e
    assert "another_key" in e
    assert e["simple_key"].startswith("ENC[")
    assert e["another_key"].startswith("ENC[")
    for i in range(e["list_values"].__len__()):
        assert e["list_values"][i].startswith("ENC[")


def test_smart_encrypt_no_changes(tmp_path: Path) -> None:
    """Test sops.Sops.smart_encrypt function."""
    sops_file = tmp_path / "secret.yaml"

    sops = sopsy.Sops(sops_file)
    sops.encrypt(COMPLEX_DATA)
    before = sops_file.read_text()

    sops.smart_encrypt(COMPLEX_DATA)

    after = sops_file.read_text()
    assert before == after


def test_smart_encrypt_value_change(tmp_path: Path) -> None:
    """Test sops.Sops.smart_encrypt function."""
    sops_file = tmp_path / "secret.yaml"

    sops = sopsy.Sops(sops_file)
    sops.encrypt(COMPLEX_DATA)
    before = utils.get_dict(sops_file.read_text())

    new_data = deepcopy(COMPLEX_DATA)
    new_data["simple_key"] = "new_value"

    sops.smart_encrypt(new_data)

    after = utils.get_dict(sops_file.read_text())
    assert before != after
    assert new_data == sops.decrypt()
    assert before["simple_key"] != after["simple_key"]
    assert before["another_key"] == after["another_key"]
    assert before["list_values"] == after["list_values"]
    assert new_data == sops.decrypt()


def test_smart_encrypt_key_removed(tmp_path: Path) -> None:
    """Test sops.Sops.smart_encrypt function."""
    sops_file = tmp_path / "secret.yaml"

    sops = sopsy.Sops(sops_file)
    sops.encrypt(COMPLEX_DATA)
    before = utils.get_dict(sops_file.read_text())

    new_data = deepcopy(COMPLEX_DATA)
    new_data.pop("simple_key")

    sops.smart_encrypt(new_data)

    after = utils.get_dict(sops_file.read_text())
    assert before != after
    assert new_data == sops.decrypt()

    assert "simple_key" not in after
    assert before["another_key"] == after["another_key"]
    assert before["list_values"] == after["list_values"]


def test_smart_encrypt_key_added(tmp_path: Path) -> None:
    sops_file = tmp_path / "secret.yaml"

    sops = sopsy.Sops(sops_file)
    sops.encrypt(COMPLEX_DATA)
    before = utils.get_dict(sops_file.read_text())

    new_data = deepcopy(COMPLEX_DATA)
    new_data["new_key"] = "new_value"

    sops.smart_encrypt(new_data)

    after = utils.get_dict(sops_file.read_text())
    assert before != after
    assert new_data == sops.decrypt()

    assert "new_key" in after
    assert before["simple_key"] == after["simple_key"]
    assert before["another_key"] == after["another_key"]
    assert before["list_values"] == after["list_values"]


def test_smart_encrypt_key_nested_added(tmp_path: Path) -> None:
    sops_file = tmp_path / "secret.yaml"

    sops = sopsy.Sops(sops_file)
    sops.encrypt(COMPLEX_DATA)
    before = utils.get_dict(sops_file.read_text())

    new_data = deepcopy(COMPLEX_DATA)
    new_data["new_key"] = {"nested_key": "nested_value"}

    sops.smart_encrypt(new_data)

    after = utils.get_dict(sops_file.read_text())
    assert before != after
    assert new_data == sops.decrypt()

    assert "new_key" in after
    assert "nested_key" in after["new_key"]
    assert after["new_key"]["nested_key"].startswith("ENC[")

    assert before["simple_key"] == after["simple_key"]
    assert before["another_key"] == after["another_key"]
    assert before["list_values"] == after["list_values"]


@pytest.mark.parametrize("ignore_order", [True, False])
def test_smart_encrypt_key_list_add(tmp_path: Path, *, ignore_order: bool) -> None:
    """Test sops.Sops.smart_encrypt function."""
    sops_file = tmp_path / "secret.yaml"

    sops = sopsy.Sops(sops_file)
    sops.encrypt(COMPLEX_DATA)
    before = utils.get_dict(sops_file.read_text())

    new_data = deepcopy(COMPLEX_DATA)
    new_data["list_values"].append("new_item")

    sops.smart_encrypt(new_data, ignore_order=ignore_order)

    after = utils.get_dict(sops_file.read_text())
    assert before != after
    assert new_data == sops.decrypt()

    assert before["simple_key"] == after["simple_key"]
    assert before["another_key"] == after["another_key"]
    assert before["list_values"] != after["list_values"]

    assert len(after["list_values"]) == len(before["list_values"]) + 1


def test_smart_encrypt_key_list_add_multiple(tmp_path: Path) -> None:
    """Test sops.Sops.smart_encrypt function."""
    sops_file = tmp_path / "secret.yaml"

    sops = sopsy.Sops(sops_file)
    sops.encrypt(COMPLEX_DATA)
    before = utils.get_dict(sops_file.read_text())

    new_data = deepcopy(COMPLEX_DATA)
    new_data["list_values"].append("new_item1")
    new_data["list_values"].append("new_item2")
    new_data["list_values"].append("new_item3")

    sops.smart_encrypt(new_data)

    after = utils.get_dict(sops_file.read_text())
    assert before != after
    assert new_data == sops.decrypt()

    assert before["simple_key"] == after["simple_key"]
    assert before["another_key"] == after["another_key"]
    assert before["list_values"] != after["list_values"]

    assert len(after["list_values"]) == len(before["list_values"]) + 3


@pytest.mark.parametrize("ignore_order", [True, False])
def test_smart_encrypt_key_list_add_in_middle(
    tmp_path: Path, *, ignore_order: bool
) -> None:
    """Test sops.Sops.smart_encrypt function."""
    sops_file = tmp_path / "secret.yaml"

    sops = sopsy.Sops(sops_file)
    sops.encrypt(COMPLEX_DATA)
    before = utils.get_dict(sops_file.read_text())

    new_data = deepcopy(COMPLEX_DATA)
    new_data["list_values"].insert(5, "new_item1")

    sops.smart_encrypt(new_data, ignore_order=ignore_order)

    after = utils.get_dict(sops_file.read_text())
    assert before != after
    assert new_data == sops.decrypt()

    assert before["simple_key"] == after["simple_key"]
    assert before["another_key"] == after["another_key"]
    assert before["list_values"] != after["list_values"]

    assert len(after["list_values"]) == len(before["list_values"]) + 1


@pytest.mark.parametrize("ignore_order", [True, False])
def test_smart_encrypt_key_list_change(tmp_path: Path, *, ignore_order: bool) -> None:
    """Test sops.Sops.smart_encrypt function."""
    sops_file = tmp_path / "secret.yaml"

    sops = sopsy.Sops(sops_file)
    sops.encrypt(COMPLEX_DATA)
    before = utils.get_dict(sops_file.read_text())

    new_data = deepcopy(COMPLEX_DATA)
    new_data["list_values"][1] = "new_item"

    sops.smart_encrypt(new_data, ignore_order=ignore_order)

    after = utils.get_dict(sops_file.read_text())
    assert before != after
    assert new_data == sops.decrypt()

    assert before["simple_key"] == after["simple_key"]
    assert before["another_key"] == after["another_key"]
    assert before["list_values"] != after["list_values"]


@pytest.mark.parametrize("ignore_order", [True, False])
def test_smart_encrypt_key_list_pop(tmp_path: Path, *, ignore_order: bool) -> None:
    """Test sops.Sops.smart_encrypt function."""
    sops_file = tmp_path / "secret.yaml"

    sops = sopsy.Sops(sops_file)
    sops.encrypt(COMPLEX_DATA)
    before = utils.get_dict(sops_file.read_text())

    new_data = deepcopy(COMPLEX_DATA)
    new_data["list_values"].pop()

    sops.smart_encrypt(new_data, ignore_order=ignore_order)

    after = utils.get_dict(sops_file.read_text())
    assert before != after
    assert new_data == sops.decrypt()

    assert before["simple_key"] == after["simple_key"]
    assert before["another_key"] == after["another_key"]
    assert before["list_values"] != after["list_values"]


@pytest.mark.parametrize("ignore_order", [True, False])
def test_smart_encrypt_key_list_pop_multiple(
    tmp_path: Path, *, ignore_order: bool
) -> None:
    """Test sops.Sops.smart_encrypt function."""
    sops_file = tmp_path / "secret.yaml"

    sops = sopsy.Sops(sops_file)
    sops.encrypt(COMPLEX_DATA)
    before = utils.get_dict(sops_file.read_text())

    new_data = deepcopy(COMPLEX_DATA)
    new_data["list_values"].pop()
    new_data["list_values"].pop()
    new_data["list_values"].pop()

    sops.smart_encrypt(new_data, ignore_order=ignore_order)

    after = utils.get_dict(sops_file.read_text())
    assert before != after
    assert new_data == sops.decrypt()

    assert before["simple_key"] == after["simple_key"]
    assert before["another_key"] == after["another_key"]
    assert before["list_values"] != after["list_values"]


@pytest.mark.parametrize("ignore_order", [True, False])
def test_smart_encrypt_key_list_complex_changes(
    tmp_path: Path, *, ignore_order: bool
) -> None:
    """Test sops.Sops.smart_encrypt function."""
    sops_file = tmp_path / "secret.yaml"

    sops = sopsy.Sops(sops_file)
    sops.encrypt(COMPLEX_DATA)
    before = utils.get_dict(sops_file.read_text())

    new_data = deepcopy(COMPLEX_DATA)
    new_data["list_values"] = ["item1", "item3", "item5"]

    sops.smart_encrypt(new_data, ignore_order=ignore_order)

    after = utils.get_dict(sops_file.read_text())
    assert before != after
    assert new_data == sops.decrypt()

    assert before["simple_key"] == after["simple_key"]
    assert before["another_key"] == after["another_key"]
    assert before["list_values"] != after["list_values"]


@pytest.mark.parametrize("ignore_order", [True, False])
def test_smart_encrypt_key_list_stress_test(
    tmp_path: Path, *, ignore_order: bool
) -> None:
    """Test sops.Sops.smart_encrypt function."""
    sops_file = tmp_path / "secret.yaml"

    data = {
        "list": [
            {
                "id": 1,
                "name": "item1",
                "properties": {"prop1": "value1.1", "prop2": "value2.2"},
            },
            {
                "id": 2,
                "name": "item2",
                "properties": {"prop1": "alpha", "prop2": "beta"},
            },
            {
                "id": 3,
                "name": "item3",
                "properties": {"prop1": "gamma", "prop2": "delta"},
            },
            {
                "id": 4,
                "name": "item4",
                "properties": {"prop1": "epsilon", "prop2": "zeta"},
            },
            {
                "id": 5,
                "name": "item5",
                "properties": {"prop1": "eta", "prop2": "theta"},
            },
            {
                "id": 6,
                "name": "item6",
                "properties": {"prop1": "iota", "prop2": "kappa"},
            },
            {
                "id": 7,
                "name": "item7",
                "properties": {"prop1": "lambda", "prop2": "mu"},
            },
            {"id": 8, "name": "item8", "properties": {"prop1": "nu", "prop2": "xi"}},
            {
                "id": 9,
                "name": "item9",
                "properties": {"prop1": "omicron", "prop2": "pi"},
            },
            {
                "id": 10,
                "name": "item10",
                "properties": {"prop1": "rho", "prop2": "sigma"},
            },
        ]
    }
    new_data = {
        "list": [
            {
                "id": 7,
                "name": "item7",
                "properties": {"prop1": "lambda", "prop2": "mu"},
            },
            {
                "id": 3,
                "name": "item3_modified",
                "properties": {"prop1": "gamma_new", "prop2": "delta"},
            },
            {
                "id": 11,
                "name": "item11",
                "properties": {"prop1": "tau", "prop2": "upsilon"},
            },
            {
                "id": 1,
                "name": "item1",
                "properties": {"prop1": "value1.1", "prop2": "value2.2"},
            },
            {
                "id": 9,
                "name": "item9",
                "properties": {"prop1": "omicron", "prop2": "pi"},
            },
            {
                "id": 12,
                "name": "item12",
                "properties": {"prop1": "phi", "prop2": "chi"},
            },
            {"id": 8, "name": "item8", "properties": {"prop1": "nu", "prop2": "xi"}},
            {
                "id": 6,
                "name": "item6",
                "properties": {"prop1": "iota_updated", "prop2": "kappa"},
            },
        ]
    }

    sops = sopsy.Sops(sops_file)
    sops.encrypt(data)
    before = utils.get_dict(sops_file.read_text())

    sops.smart_encrypt(new_data, ignore_order=ignore_order)

    after = utils.get_dict(sops_file.read_text())
    assert before != after
    assert new_data == sops.decrypt()

def test_load_from_json_raw_data():
    sops = sopsy.Sops.from_data(SECRET_JSON, file_type=sopsy.SopsyInOutType.JSON)
    data = sops.decrypt()
    assert data == PLAIN_DATA

def test_load_from_yaml_raw_data():
    sops = sopsy.Sops.from_data(SECRET_YAML, file_type=sopsy.SopsyInOutType.YAML)
    data = sops.decrypt()
    assert data == PLAIN_DATA

def test_write_json_from_raw_data():
    sops = sopsy.Sops.from_data(data="", file_type=sopsy.SopsyInOutType.JSON)
    sops.smart_encrypt(PLAIN_DATA)
    data = sops.decrypt()
    assert data == PLAIN_DATA


def test_write_yaml_from_raw_data():
    sops = sopsy.Sops.from_data(data="", file_type=sopsy.SopsyInOutType.YAML)
    sops.smart_encrypt(PLAIN_DATA)
    data = sops.decrypt()
    assert data == PLAIN_DATA



def _not_return_sops_path(*_args: Any, **_kwargs: Any) -> None:
    return None


def _return_sops_path(*args: Any, **_kwargs: Any) -> Path:
    return Path(*args)


def _mock_subprocess_run(*_args: Any, **_kwargs: Any) -> object:
    return subprocess.CompletedProcess(
        args=[], returncode=0, stdout=b'{"hello": "world"}'
    )


def _mock_subprocess_run_fail(*_args: Any, **_kwargs: Any) -> NoReturn:
    raise subprocess.CalledProcessError(cmd=[], returncode=1, stderr=b"pytest")
