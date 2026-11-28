require 'json'

package = JSON.parse(File.read(File.join(__dir__, '..', 'package.json')))

# The iOS half of the native module ConnectivitizerNative (UDP sockets and the phone's addresses); Expo's
# autolinking finds it through expo-module.config.json.
Pod::Spec.new do |s|
  s.name           = 'ConnectivitizerReactNative'
  s.version        = package['version']
  s.summary        = package['description']
  s.license        = package['license']
  s.author         = package['author']
  s.homepage       = package['homepage']
  s.platforms      = { :ios => '15.1' }
  s.swift_version  = '5.9'
  s.source         = { :git => 'https://github.com/huelake/connectivitizer-sdk.git' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'

  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
  s.source_files = '**/*.swift'
end
