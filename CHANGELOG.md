# Changelog

## [1.3.0](https://github.com/vaintrub/logto-go/compare/v1.2.0...v1.3.0) (2026-12-08)


### Features

* update Logto Docker image to version 1.47.0 ([c212146](https://github.com/vaintrub/logto-go/commit/c212146d7557c10548e80484a1cb83dfdf41c141))
* update Logto Docker image to version 1.47.0 ([d6da8d9](https://github.com/vaintrub/logto-go/commit/d6da8d93bc8731c2efeaeec33f4ed9a00bfb14f7))

## [1.2.0](https://github.com/vaintrub/logto-go/compare/v1.1.7...v1.2.0) (2026-12-08)


### Features

* filter organization members by role and query ([7920608](https://github.com/vaintrub/logto-go/commit/7920608f1341335b22a38289dd53f1973404374b))
* filter organization members by role and query ([ec5ec6b](https://github.com/vaintrub/logto-go/commit/ec5ec6bc9195802c8d305d1cf583d84547b40a71))

## [1.1.7](https://github.com/vaintrub/logto-go/compare/v1.1.6...v1.1.7) (2026-04-02)


### Features

* added an update invitation status method ([6747c36](https://github.com/vaintrub/logto-go/commit/6747c3643caa23645a49eb600531d743c6a287ce))
* tests ([9b13803](https://github.com/vaintrub/logto-go/commit/9b138036bfac571cab767ce85ffced11dff3a993))
* updateStatus function ([a494b36](https://github.com/vaintrub/logto-go/commit/a494b3609b60d42bcce3d90403ba484b11381d60))

## [1.1.6](https://github.com/vaintrub/logto-go/compare/v1.1.5...v1.1.6) (2026-03-24)


### Features

* extended listOrganizations parameter ([1571c32](https://github.com/vaintrub/logto-go/commit/1571c32ddca4328d0ad3a37e27c4c8cb7caaa7f0))
* extended listOrganizations parameter ([e5e2c94](https://github.com/vaintrub/logto-go/commit/e5e2c940624bdbf061662878f77d6b74092d830b))


### Bug Fixes

* made paginated function private again ([357ff39](https://github.com/vaintrub/logto-go/commit/357ff393b24ede42d6e9a06be28dd46dc15a392f))

## [1.1.5](https://github.com/vaintrub/logto-go/compare/v1.1.4...v1.1.5) (2026-03-09)


### Features

* add GetUserRoles, ReplaceUserRoles, PatchCustomData and flexible CreateUser ([f7b2843](https://github.com/vaintrub/logto-go/commit/f7b2843338b259f26968fe34a8b9d95ba4313e73))
* add GetUserRoles, ReplaceUserRoles, PatchCustomData and flexible CreateUser ([150c610](https://github.com/vaintrub/logto-go/commit/150c610cf43c42fa01937271b264bf83c833d261))


### Bug Fixes

* add expectCodes to ReplaceUserRoles for 204 No Content ([94f9a40](https://github.com/vaintrub/logto-go/commit/94f9a40212756b4271d97693840876ac05cf4a6d))
* update TestValidationErrors to match new CreateUser validation ([09f1663](https://github.com/vaintrub/logto-go/commit/09f1663ba8d6b1bcb1d0602c6f93952b710cf930))

## [1.1.4](https://github.com/vaintrub/logto-go/compare/v1.1.3...v1.1.4) (2026-01-15)


### Bug Fixes

* iterator ([db5e4f0](https://github.com/vaintrub/logto-go/commit/db5e4f057f92ac3fbad502694ab2f62e4d2129a1))
* iterator ([721e37c](https://github.com/vaintrub/logto-go/commit/721e37ca3b325b82a229513f180d1a71496ccd67))

## [1.1.3](https://github.com/vaintrub/logto-go/compare/v1.1.2...v1.1.3) (2025-12-26)


### Features

* added full models & iterator ([b82b7cc](https://github.com/vaintrub/logto-go/commit/b82b7cc4aec7e396b93a85410846b9069c717f02))
* added jwt customizer methods ([3c68e07](https://github.com/vaintrub/logto-go/commit/3c68e07e3ac00a0508b0f99cfb7a7a0c6ef20006))
* added jwt customizer methods ([a80beec](https://github.com/vaintrub/logto-go/commit/a80beec6f1297a53c39432b063bfc4c0c7c1df6b))


### Bug Fixes

* client/impersonation ([3048435](https://github.com/vaintrub/logto-go/commit/30484352058f6fafec1253f0482b525c7dd26481))
* testcontainer ([f8e4786](https://github.com/vaintrub/logto-go/commit/f8e4786bbbcb66ba123e1cc577a153fbf97127e0))
* use testcontainers HostInternal for cross-platform container-to-host communication ([82ad043](https://github.com/vaintrub/logto-go/commit/82ad0433f9016645356bc87100d135aacd8c9285))


### Miscellaneous Chores

* release 1.1.3 ([d19d80a](https://github.com/vaintrub/logto-go/commit/d19d80afb63a516ebe16c952b2edff3d0c3f315b))

## [1.1.2](https://github.com/vaintrub/logto-go/compare/v1.1.1...v1.1.2) (2025-12-24)


### Features

* added impersonation ([5a5865c](https://github.com/vaintrub/logto-go/commit/5a5865ca1b49b92d21ec09d5e30cc5e676485021))
* added impersonation ([113918f](https://github.com/vaintrub/logto-go/commit/113918f0f536a5cfdfa66fcfdf89ca14bb07cc9d))


### Miscellaneous Chores

* release 1.1.2 ([039024d](https://github.com/vaintrub/logto-go/commit/039024d5e3bbd4b40af6d7b5a101fbcd73b06bf5))

## [1.1.1](https://github.com/vaintrub/logto-go/compare/v1.1.0...v1.1.1) (2025-12-23)


### Features

* added handler for resource api scopes ([f9d7a76](https://github.com/vaintrub/logto-go/commit/f9d7a767509d674257bda3804725e9d6a5bb183b))
* added handler for resource api scopes ([7749454](https://github.com/vaintrub/logto-go/commit/77494547ef8c568c100989a8f5b92065b435e11e))


### Miscellaneous Chores

* release 1.1.1 ([db65d4b](https://github.com/vaintrub/logto-go/commit/db65d4ba203f0ccc69b491bdc1c04dcffcc35946))

## [1.1.0](https://github.com/vaintrub/logto-go/compare/v1.0.6...v1.1.0) (2025-12-18)


### Features

* added GetUserScopesInOrganization handler ([fdfa953](https://github.com/vaintrub/logto-go/commit/fdfa9537a4edead8ba3dc2b8bc8abd926f2111d5))

## [1.0.6](https://github.com/vaintrub/logto-go/compare/v1.0.5...v1.0.6) (2025-12-17)


### Features

* added validator errors ([1d23133](https://github.com/vaintrub/logto-go/commit/1d23133404be736748d8b7ce85f0dbac243bd464))


### Bug Fixes

* endpoint trailing slash ([1d23133](https://github.com/vaintrub/logto-go/commit/1d23133404be736748d8b7ce85f0dbac243bd464))


### Miscellaneous Chores

* release 1.0.6 ([4973f99](https://github.com/vaintrub/logto-go/commit/4973f998be4562eb75e7a6400aea8575b7049520))

## [1.0.5](https://github.com/vaintrub/logto-go/compare/v1.0.4...v1.0.5) (2025-12-15)


### ⚠ BREAKING CHANGES

* removed resresh token in validator constructor

### Features

* removed resresh token in validator constructor ([8739d10](https://github.com/vaintrub/logto-go/commit/8739d10c80d6f799e6ec796ad3d49e8b1fea08da))


### Miscellaneous Chores

* release 1.0.5 ([ee3d775](https://github.com/vaintrub/logto-go/commit/ee3d775b0a462487ce21edda85d870ad5d8665f9))

## [1.0.4](https://github.com/vaintrub/logto-go/compare/v1.0.3...v1.0.4) (2025-12-11)


### Features

* added auth for orgs ([5b61b5b](https://github.com/vaintrub/logto-go/commit/5b61b5b940d5401eef533cd70206b4e153789287))
* added global roles support ([e17caea](https://github.com/vaintrub/logto-go/commit/e17caea014ee8aabc141c880efe617b2b1ba52a6))


### Miscellaneous Chores

* release 1.0.4 ([9ccbab3](https://github.com/vaintrub/logto-go/commit/9ccbab39f02e2b5c14105d4f2a2eb7196da65195))

## [1.0.3](https://github.com/vaintrub/logto-go/compare/v1.0.2...v1.0.3) (2025-12-02)


### Miscellaneous Chores

* release 1.0.3 ([64b24e2](https://github.com/vaintrub/logto-go/commit/64b24e2298afee4c4e3aabc4418bf5edb2fac368))

## [1.0.2](https://github.com/vaintrub/logto-go/compare/v1.0.1...v1.0.2) (2025-11-30)


### Bug Fixes

* added primaryEmail & redirects to app ([ab575ce](https://github.com/vaintrub/logto-go/commit/ab575ce918a9b0223c775a34b2cb5a822941e729))

## [1.0.1](https://github.com/vaintrub/logto-go/compare/v1.0.0...v1.0.1) (2025-11-30)


### Features

* added create user & apps handlers ([04f5856](https://github.com/vaintrub/logto-go/commit/04f585631e6b15a955787f780b711494fbcb2161))


### Miscellaneous Chores

* release 1.0.1 ([8a4ff89](https://github.com/vaintrub/logto-go/commit/8a4ff892714f2b46f48501bbbeabd8b077d08005))

## 1.0.0 (2025-11-29)


### Features

* management api for logto ([860b051](https://github.com/vaintrub/logto-go/commit/860b0511dd9279bb1c52ddf30bc7515d88da9d07))
