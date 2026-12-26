'use strict';

// Runs octocov and prints its figure. Coverage never decides whether a change is
// good, so every problem becomes a warning and nothing here throws.
//
// env: OCTOCOV (the binary), OCTOCOV_CONFIG, GITHUB_WORKSPACE, GITHUB_EVENT_NAME,
// OCTOCOV_TIME_LIMIT (seconds, 90 unless set).
module.exports = async function report({ core, exec, env = process.env }) {
  const warn = (reason) => core.warning(`coverage: ${reason}`);
  let stdout = '';
  let stderr = '';
  let status;

  try {
    const limit = env.OCTOCOV_TIME_LIMIT || '90';
    const args = ['--kill-after=5', limit, env.OCTOCOV, '--config', env.OCTOCOV_CONFIG];
    status = await exec.exec('timeout', args, {
      cwd: env.GITHUB_WORKSPACE || undefined,
      ignoreReturnCode: true,
      silent: true,
      listeners: {
        stdout: (data) => { stdout += data.toString(); },
        stderr: (data) => { stderr += data.toString(); },
      },
    });
  } catch (error) {
    warn(`octocov could not be run: ${error.message}`);
    return;
  }

  const plain = (text) => text.replace(/\x1b\[[0-9;]*m/g, '');
  const out = plain(stdout);
  const errors = plain(stderr);

  // The output can hold file names from the change under test.
  const token = `coverage-${process.pid}-${Math.random().toString(36).slice(2)}`;
  core.info(`::stop-commands::${token}`);
  core.info(out);
  core.info(errors);
  core.info(`::${token}::`);

  const lastError = errors.split('\n').map((line) => line.trim()).filter(Boolean).pop() || 'no message';
  // timeout's own statuses: 124 and 137 for the limit, 126 and 127 for no start.
  if (status === 124 || status === 137) {
    warn('octocov did not finish in time');
    return;
  }
  if (status === 126 || status === 127) {
    warn(`octocov could not be run: ${lastError}`);
    return;
  }
  if (status !== 0) {
    warn(`octocov exited with status ${status}: ${lastError}`);
  }
  // octocov carries on, with status 0, after these.
  for (const line of errors.split('\n')) {
    if (line.startsWith('Skip some of the code coverage reports')
      || (env.GITHUB_EVENT_NAME === 'pull_request'
        && line.startsWith('Skip commenting report to pull request'))) {
      warn(line.trim());
    }
  }

  const figure = out.match(/^[ \t]*Coverage[ \t]+(\d+(?:\.\d+)?)%[ \t\r]*$/m);
  if (!figure) {
    warn('octocov printed no coverage figure');
    return;
  }
  core.info(`Coverage: ${Number(figure[1]).toFixed(1)}%`);
};
