
export default defineContentScript({
  matches: ['https://github.com/*'],

  main() {
    const url = window.location.pathname;

    const commitMatch = url.match(
      /^\/([^/]+)\/([^/]+)\/commit\/([a-f0-9]{7,40})\/?/
    );

    if (!commitMatch) {
      return;
    }

    const [, owner, repository, sha] = commitMatch;

    console.log('Commit Guard: GitHub commit detected');

    console.log({
      repo: `${owner}/${repository}`,
      sha,
    });
  },
});
