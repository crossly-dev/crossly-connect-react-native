# Podspec for @crossly/connect-react-native's native module. No third-party pods: Network and WebKit are system
# frameworks. Expo autolinking finds it through ../expo-module.config.json.

require 'json'

package = JSON.parse(File.read(File.join(__dir__, '..', 'package.json')))

Pod::Spec.new do |s|
  s.name           = 'CrosslyConnectReactNative'
  s.version        = package['version']
  s.summary        = package['description']
  s.description    = package['description']
  s.license        = package['license']
  s.author         = 'Crossly'
  s.homepage       = 'https://crossly.net'
  # The install floor follows ExpoModulesCore. The proxy itself needs iOS 17 and is gated at runtime (#available),
  # so an older phone gets canProxy() = { ok: false, reason: 'ios_too_old' } instead of an app that will not install.
  s.platforms      = { :ios => '16.4' }
  s.swift_version  = '5.9'
  s.source         = { git: 'https://github.com/crossly-dev/crossly' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'
  s.frameworks = 'Network', 'WebKit', 'Security', 'CryptoKit'

  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'SWIFT_COMPILATION_MODE' => 'wholemodule'
  }

  s.source_files = '**/*.{h,m,mm,swift,hpp,cpp}'
  s.exclude_files = 'Tests/**/*'

  # XCTest for the loopback forwarder's rules (CONNECT parser, host allowlist): `pod lib lint` / an app's test target.
  s.test_spec 'Tests' do |t|
    t.source_files = 'Tests/**/*.swift'
  end
end
