import pytest


def test_report_read_has_a_hard_byte_cap(tmp_path):
    from tool_runtime.runner import read_report, LIMIT
    path = tmp_path / "report.json"
    path.write_bytes(b"x"*(LIMIT+1))
    with pytest.raises(ValueError):
        read_report(path)


def test_regular_bounded_report_is_preserved(tmp_path):
    from tool_runtime.runner import read_report
    path = tmp_path / "report.json"
    path.write_bytes(b'{"results":[]}')
    assert read_report(path) == b'{"results":[]}'


@pytest.mark.parametrize("tool", ["nuclei;echo unsafe", "../ffuf", "bash", "", "Nuclei"])
def test_job_input_cannot_select_an_executable_or_arguments(tool):
    from tool_runtime.runner import invocation
    with pytest.raises(ValueError):
        invocation(tool)


def test_missing_zap_addon_refuses_without_deleting_installed_packages(tmp_path):
    from tool_runtime.select_zap_addons import select
    from zipfile import ZipFile
    package = tmp_path / 'network-beta-0.33.0.zap'
    with ZipFile(package, 'w') as archive:
        archive.writestr('ZapAddOn.xml', '<zapaddon><version>0.33.0</version></zapaddon>')
    with pytest.raises(ValueError, match='lacks required'):
        select(tmp_path)
    assert package.is_file()
