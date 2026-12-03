/**
 * Expo config plugin for @crossly/connect-react-native:  "plugins": ["@crossly/connect-react-native"]
 *
 * The native module itself is linked by Expo autolinking (expo-module.config.json); this plugin only makes the
 * project able to build it:
 *   iOS      raises Podfile.properties.json `ios.deploymentTarget` to at least 16.4 (the pod's install floor; the
 *            proxy itself needs iOS 17 and is checked at runtime by canProxy()). A higher target is left alone.
 *   Android  nothing to change: the module brings androidx.webkit itself, and react-native-webview answers the
 *            relay's proxy challenge.
 *
 * Options: { ios?: { deploymentTarget?: string } } to raise the floor further.
 */
const { withPodfileProperties } = require('expo/config-plugins');

const MIN_IOS = '16.4';

function versionAtLeast(a, b) {
  const pa = String(a).split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b).split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] || 0;
    const y = pb[i] || 0;
    if (x !== y) return x > y;
  }
  return true;
}

function withCrosslyConnect(config, options = {}) {
  const wanted = (options.ios && options.ios.deploymentTarget) || MIN_IOS;
  const floor = versionAtLeast(wanted, MIN_IOS) ? wanted : MIN_IOS;
  return withPodfileProperties(config, (cfg) => {
    const current = cfg.modResults['ios.deploymentTarget'];
    if (!current || !versionAtLeast(current, floor)) cfg.modResults['ios.deploymentTarget'] = floor;
    return cfg;
  });
}

module.exports = withCrosslyConnect;
module.exports.versionAtLeast = versionAtLeast;
