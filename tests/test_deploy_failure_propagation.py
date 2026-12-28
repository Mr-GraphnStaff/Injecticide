"""Execute the real Bash functions in conditional context with fake side effects."""
import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASH = str(Path('C:/Program Files/Git/bin/bash.exe')) if os.name == 'nt' else shutil.which('bash')
pytestmark = pytest.mark.skipif(not BASH or not Path(BASH).is_file(), reason='Bash unavailable')


def run_functions(tmp_path, suffix, **environment):
    source = (ROOT / 'deploy/pi/injecticide-deploy').read_text(encoding='utf8')
    prefix = source.rsplit('\nmain "$@"', 1)[0]
    script = tmp_path / 'harness.sh'
    script.write_text(prefix + '\n' + suffix, encoding='utf8', newline='\n')
    return subprocess.run([BASH, str(script)], text=True, capture_output=True,
                          env={**os.environ, **environment}, check=False)


@pytest.mark.parametrize('failure', ['checkout','config','down','pull','remove','build','up','health'])
def test_critical_failure_cannot_be_hidden_by_later_success_inside_if(tmp_path, failure):
    result = run_functions(tmp_path, r'''
record() { printf 'DEPLOY_TEST_EVENT:%s\n' "$1"; [[ "$1" != "$FAIL_AT" ]]; }
git() { record checkout; }
compose() { record "$2"; }
remove_injecticide_images() { record remove; }
wait_for_health() { record health; }
if deploy_commit 1111111111111111111111111111111111111111; then
  exit 42
else
  exit 0
fi
''', FAIL_AT=failure)
    assert result.returncode == 0, result.stdout + result.stderr
    steps = ['checkout','config','down','pull','remove','build','up','health']
    # Trace control flow without introducing per-event filesystem append opens.
    # The fixed prefix separates test events from the real wrapper's log output.
    events = [line.removeprefix('DEPLOY_TEST_EVENT:') for line in result.stdout.splitlines()
              if line.startswith('DEPLOY_TEST_EVENT:')]
    assert events == steps[:steps.index(failure)+1], result.stdout + result.stderr


def test_failed_image_enumeration_is_not_a_successful_empty_list(tmp_path):
    result = run_functions(tmp_path, '''
docker() { return 9; }
if remove_injecticide_images; then exit 42; else exit 0; fi
''')
    assert result.returncode == 0, result.stdout + result.stderr


def test_healthy_web_page_does_not_hide_unhealthy_sandbox(tmp_path):
    result = run_functions(tmp_path, r'''
curl() { return 0; }
sleep() { return 0; }
docker() {
  if [[ "${@: -1}" == "injecticide-skill-sandbox" ]]; then
    printf 'restarting unhealthy\n'
  else
    printf 'running healthy\n'
  fi
}
if wait_for_health; then exit 42; else exit 0; fi
''')
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize('failure', ['none', 'image', 'down', 'users', 'volume', 'helper'])
def test_research_rollback_fence_fails_closed_and_orders_shutdown(tmp_path, failure):
    result = run_functions(tmp_path, r'''
exec 3>&2
compose() { printf 'EVENT:down\n'; [[ "$FAIL_AT" != down ]]; }
timeout() { shift 3; "$@"; }
docker() {
  printf 'EVENT:%s\n' "$1" >&3
  case "$1" in
    image) [[ "$FAIL_AT" != image ]] || return 9; printf 'sha256:immutable\n' ;;
    ps) [[ "$FAIL_AT" != users ]] || printf 'active-catalog-user\n' ;;
    volume) if [[ "$FAIL_AT" == volume ]]; then printf 'local {"device":"/network"}\n'; else printf 'local null\n'; fi ;;
    run) [[ "$*" == *'--user 10001:10001'* ]] || return 8
         [[ "$*" == *'sha256:immutable'* ]] || return 8
         [[ "$FAIL_AT" != helper ]] ;;
    rm) return 0 ;;
  esac
}
if prepare_research_rollback 1111111111111111111111111111111111111111; then
  printf 'EVENT:older-start-permitted\n'
else
  printf 'EVENT:older-start-blocked\n'
fi
''', FAIL_AT=failure)
    assert result.returncode == 0, result.stdout + result.stderr
    output = result.stdout + result.stderr
    assert ('EVENT:older-start-permitted' in output) == (failure == 'none')
    assert ('EVENT:run' in output) == (failure in {'none', 'helper'})
    assert ('EVENT:rm' in output) == (failure == 'helper')
    if failure != 'image':
        assert 'EVENT:down' in output


def test_actual_rollback_call_requires_completed_catalog_fence():
    source = (ROOT / 'deploy/pi/injecticide-deploy').read_text(encoding='utf8')
    rollback = source.split('log "Rolling back to ${previous_commit}."', 1)[1]
    assert rollback.index('prepare_research_rollback') < rollback.index('deploy_commit "$previous_commit"')
    assert 'prepare_research_rollback "$requested_commit" ||' in rollback
    assert 'older startup is blocked' in rollback
