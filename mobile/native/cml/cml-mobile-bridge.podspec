require "json"

package = JSON.parse(File.read(File.join(__dir__, "package.json")))
folly_compiler_flags = '-DFOLLY_NO_CONFIG -DFOLLY_MOBILE=1 -DFOLLY_USE_LIBCPP=1 -Wno-comma -Wno-shorten-64-to-32'

Pod::Spec.new do |s|
  s.name = "cml-mobile-bridge"
  s.version = package["version"]
  s.summary = package["description"]
  s.homepage = "https://github.com/MorrowWallet/cardano-wallet-mobile"
  s.license = package["license"]
  s.authors = package["author"]
  s.platforms = { :ios => "15.1" }
  s.source = { :git => "https://github.com/MorrowWallet/cardano-wallet-mobile", :tag => "#{s.version}" }
  s.source_files = "ios/**/*.{h,m,mm}", "cpp/NativeCmlMobileBridgeModule.{h,cpp}", "cpp/cml_mobile_bridge_ffi_contract.cpp"
  s.requires_arc = true
  s.module_name = "CmlMobileBridge"
  s.script_phase = {
    :name => "Build CML Rust Library",
    :script => 'bash "${PODS_TARGET_SRCROOT}/ios/build.sh"',
    :execution_position => :before_compile
  }
  s.compiler_flags = folly_compiler_flags + ' -DRCT_NEW_ARCH_ENABLED=1 -Wc++17-extensions'
  s.vendored_libraries = ["$(CONFIGURATION_BUILD_DIR)/libreact_native_haskell_shelley.a"]
  s.libraries = "react_native_haskell_shelley"
  s.pod_target_xcconfig = {
    "HEADER_SEARCH_PATHS" => "\"$(PODS_ROOT)/boost\" \"$(CONFIGURATION_BUILD_DIR)\"",
    "CLANG_CXX_LANGUAGE_STANDARD" => "c++17",
    "ENABLE_BITCODE" => "NO"
  }
  s.preserve_paths = "rust/**/*"

  if respond_to?(:install_modules_dependencies, true)
    install_modules_dependencies(s)
  else
    s.dependency "React-Core"
    s.dependency "React-Codegen"
    s.dependency "RCT-Folly"
    s.dependency "RCTRequired"
    s.dependency "RCTTypeSafety"
    s.dependency "React-callinvoker"
    s.dependency "React-jsi"
    s.dependency "ReactCommon/turbomodule/core"
  end
end
