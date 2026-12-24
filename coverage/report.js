'use strict';

// Runs octocov and prints its figure. Coverage never decides whether a change is
// good, so every problem becomes a warning and nothing here throws.
//
// env: OCTOCOV (the binary), OCTOCOV_CONFIG, GITHUB_WORKSPACE, GITHUB_EVENT_NAME.
module.exports = async function report({ core, exec, env = process.env }) {
  const warn = (reason) => core.warning(`coverage: ${reason}`);
  let stdout = '';
  let stderr = '';
  let status;

  try {
    status = await exec.exec(env.OCTOCOV, ['--config', env.OCTOCOV_CONFIG], {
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
