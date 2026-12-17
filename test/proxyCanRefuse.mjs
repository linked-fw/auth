// Whether the installed @_linked/server-utils lets an auth handler keep a request in
// (allowHeaders, 2.1+): checked by behaviour, not by its private methods.
export async function proxyCanRefuse() {
  const { LincdServerProxy } = await import('@_linked/server-utils/utils/LincdServerProxy');
  if (typeof LincdServerProxy.setAuthHandler !== 'function') return false;
  const previous = LincdServerProxy.authHandler ?? null;
  const realFetch = globalThis.fetch;
  let sent = false;
  globalThis.fetch = async () => {
    sent = true;
    return new Response('{}', { status: 200 });
  };
  LincdServerProxy.setAuthHandler({
    // a changed header, so that a proxy which asks only on a change asks too
    beforeRequest: () => LincdServerProxy.addDefaultHeaders({ 'X-Probe': '1' }),
    allowHeaders: () => false,
  });
  try {
    await new LincdServerProxy('http://probe.test').customPost('/probe', {}).catch(() => {});
  } finally {
    LincdServerProxy.removeDefaultHeaders('X-Probe');
    LincdServerProxy.setAuthHandler(previous);
    globalThis.fetch = realFetch;
  }
  return !sent;
}
