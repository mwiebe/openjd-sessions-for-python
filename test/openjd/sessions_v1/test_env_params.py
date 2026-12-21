# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.

"""The v1 Session enters an Environment with a Step's ``ENV_PARAMS`` values.

``Session.enter_environment(parameters=...)`` takes the Step's
``environment_parameters`` entry for the Environment
(``Step.environment_parameters_for``) and passes it to the Rust session,
which binds the values as ``Env.Param.<name>`` (PATH values and LIST[PATH]
elements path-mapped) and ``Env.RawParam.<name>`` until the Environment is
exited. The
pure-Python ``openjd.sessions.Session`` has no ENV_PARAMS.
"""

from __future__ import annotations

import json
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import pytest

from openjd.expr import SerializedSymbolTable
from openjd.model._v1 import create_job, decode_environment_template, decode_job_template
from openjd.model._v1.job import Document
from openjd.model._v1.template import AttachedEnvironmentTemplate
from openjd.sessions._v1 import (
    ActionState,
    EnvironmentParameterValues,
    PathFormat,
    PathMappingRule,
    Session,
    SessionRuntimeError,
    SessionState,
)

_EXTS = ["EXPR", "ENV_PARAMS"]


def _writer(out: Path, *fields: str) -> dict[str, Any]:
    """An action that appends ``fields``, joined by ``|``, as a line of ``out``."""
    code = "import sys; open(sys.argv[1], 'a').write('|'.join(sys.argv[2:]) + '\\n')"
    return {"command": sys.executable, "args": ["-c", code, str(out), *fields]}


def _run_until_ready(session: Session, timeout_s: float = 30.0) -> None:
    deadline = time.time() + timeout_s
    while session.state == SessionState.RUNNING and time.time() < deadline:
        time.sleep(0.05)
    assert session.state != SessionState.RUNNING, "action did not finish in time"


def _assert_succeeded(session: Session) -> None:
    status = session.action_status
    assert status is not None
    assert (status.state, status.fail_message) == (ActionState.SUCCESS, None)


def _job(out: Path, environment_templates: Any = None) -> Any:
    template = {
        "specificationVersion": "jobtemplate-2023-09",
        "extensions": _EXTS,
        "name": "J",
        "jobEnvironments": [
            {
                "name": "Lic",
                "activation": "ON_REQUEST",
                "envParameterDefinitions": [
                    {"name": "Seats", "type": "INT", "default": 1},
                    {"name": "Dir", "type": "PATH", "default": "/src/a"},
                ],
                "script": {
                    "actions": {
                        "onEnter": _writer(
                            out,
                            "enter",
                            "{{Env.Param.Seats}}",
                            "{{Env.Param.Dir}}",
                            "{{Env.RawParam.Dir}}",
                        ),
                        "onExit": _writer(out, "exit", "{{Env.Param.Seats}}"),
                    }
                },
            },
            {"name": "Other", "variables": {"A": "b"}},
        ],
        "steps": [
            {
                "name": n,
                "dependencies": [{"environment": "Lic", "parameters": {"Seats": seats}}],
                "script": {"actions": {"onRun": {"command": sys.executable, "args": ["-c", ""]}}},
            }
            for n, seats in [("A", 4), ("B", 4), ("C", 8)]
        ],
    }
    return create_job(
        job_template=decode_job_template(template=template, supported_extensions=_EXTS),
        job_parameter_values={},
        environment_templates=environment_templates,
    )


def _session(tmp_path: Path) -> Session:
    return Session(
        session_id=uuid.uuid4().hex,
        job_parameter_values={},
        session_root_directory=tmp_path,
        path_mapping_rules=[
            PathMappingRule(
                source_path_format=PathFormat.POSIX, source_path="/src", destination_path="/dst"
            )
        ],
    )


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX source paths map to POSIX paths")
def test_the_values_are_bound_until_the_environment_is_exited(tmp_path: Path) -> None:
    out = tmp_path / "out.txt"
    job = _job(out)
    values = job.steps[0].environment_parameters_for(
        document=Document.job_template(), environment="Lic"
    )
    assert isinstance(values, EnvironmentParameterValues)
    with _session(tmp_path) as session:
        identifier = session.enter_environment(
            environment=job.job_environments[0], parameters=values
        )
        _run_until_ready(session)
        _assert_succeeded(session)
        assert session.environment_parameters(identifier=identifier) == values
        session.exit_environment(identifier=identifier)
        _run_until_ready(session)
        _assert_succeeded(session)
        assert session.environment_parameters(identifier=identifier) is None
    # Env.Param maps the PATH value and Env.RawParam does not, and onExit
    # sees the values the Environment was entered with.
    assert out.read_text() == "enter|4|/dst/a|/src/a\nexit|4\n"


def test_steps_that_can_share_a_session_and_one_that_cannot(tmp_path: Path) -> None:
    """A scheduler runs Tasks of two Steps in one Session without exiting and
    entering the Job Environments between them only when both checks hold."""
    a, b, c = _job(tmp_path / "out.txt").steps
    assert a.enters_same_job_environments(b) and a.environment_parameters_equal(b)
    assert a.enters_same_job_environments(c) and not a.environment_parameters_equal(c)


def test_an_attached_environment_is_entered_with_its_values(tmp_path: Path) -> None:
    out = tmp_path / "out.txt"
    conda = decode_environment_template(
        template={
            "specificationVersion": "environment-2023-09",
            "extensions": _EXTS,
            "environment": {
                "name": "Conda",
                "envParameterDefinitions": [
                    {"name": "Pkgs", "type": "LIST[STRING]", "default": ["numpy", "scipy"]}
                ],
                "script": {
                    "actions": {"onEnter": _writer(out, "conda", "{{ Env.Param.Pkgs.join(' ') }}")}
                },
            },
        },
        supported_extensions=_EXTS,
    )
    job = _job(
        out, environment_templates=[AttachedEnvironmentTemplate(template=conda, label="conda.yaml")]
    )
    document = Document.environment_template(index=0, label="conda.yaml")
    assert job.job_environment_documents[0] == document
    values = job.steps[0].environment_parameters_for(document=document, environment="Conda")
    assert values is not None
    with _session(tmp_path) as session:
        session.enter_environment(environment=job.job_environments[0], parameters=values)
        _run_until_ready(session)
        _assert_succeeded(session)
    assert out.read_text() == "conda|numpy scipy\n"


def test_values_for_another_environment_are_refused(tmp_path: Path) -> None:
    job = _job(tmp_path / "out.txt")
    values = job.steps[0].environment_parameters_for(
        document=Document.job_template(), environment="Lic"
    )
    with _session(tmp_path) as session:
        with pytest.raises(SessionRuntimeError) as excinfo:
            session.enter_environment(environment=job.job_environments[1], parameters=values)
        assert str(excinfo.value) == (
            "Environment 'Other': invalid Environment parameter values: the values are for "
            "Environment 'Lic'."
        )
        assert session.environments_entered == ()


def test_without_values_an_action_that_reads_one_fails(tmp_path: Path) -> None:
    job = _job(tmp_path / "out.txt")
    with _session(tmp_path) as session:
        identifier = session.enter_environment(environment=job.job_environments[0])
        _run_until_ready(session)
        status = session.action_status
        assert status is not None
        assert status.state == ActionState.FAILED
        assert status.fail_message == (
            "Failed to resolve argument: Undefined variable: 'Env.Param.Seats'.\n"
            "  Env.Param.Seats\n"
            "  ~~~~~~~~~~^~~~~"
        )
        assert session.environment_parameters(identifier=identifier) is None


@pytest.mark.parametrize(
    "values, message",
    [
        pytest.param(
            [
                {"name": "Seats", "type": "int", "value": "1"},
                {"name": "Seats", "type": "int", "value": "2"},
            ],
            "Environment 'Lic': invalid Environment parameter values: parameter 'Seats' "
            "appears more than once.",
            id="duplicate",
        ),
        pytest.param(
            [{"name": "Seats", "type": "int", "value": "four"}],
            "Environment 'Lic': invalid Environment parameter values: parameter 'Seats': "
            "Cannot convert 'four' to int: invalid digit found in string.",
            id="value-not-of-its-type",
        ),
        pytest.param(
            [{"name": "Dir", "type": "path", "value": "/src/" + "a" * 32_769}],
            "Failed to apply path mapping to Env.Param.Dir: the path is 32774 bytes long, more "
            "than the limit of 32768 bytes",
            id="path-too-long",
        ),
    ],
)
def test_a_values_symbol_table_of_the_wrong_form_is_refused(
    tmp_path: Path, values: Any, message: str
) -> None:
    # openjd-sessions checks the form of the symbol table, not the values against
    # the parameter definitions, and refuses before anything is recorded.
    job = _job(tmp_path / "out.txt")
    parameters = EnvironmentParameterValues(
        document=Document.job_template(),
        environment="Lic",
        values=SerializedSymbolTable.from_json_str(json.dumps(values)),
    )
    with _session(tmp_path) as session:
        with pytest.raises(SessionRuntimeError) as excinfo:
            session.enter_environment(environment=job.job_environments[0], parameters=parameters)
        assert str(excinfo.value) == message
        assert session.environments_entered == ()
        assert session.state == SessionState.READY
