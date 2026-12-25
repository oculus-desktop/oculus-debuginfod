# The daemon's server against a fake registry, built only for `meson test`
test('server', executable(
    'test-server',
    'test-server.vala',
    meson.project_source_root() / 'src' / 'artifact.vala',
    meson.project_source_root() / 'src' / 'cache.vala',
    meson.project_source_root() / 'src' / 'registry.vala',
    meson.project_source_root() / 'src' / 'server.vala',
    dependencies: daemon_deps,
    build_by_default: false,
), env: ['FIXTURES=' + meson.current_source_dir() / 'fixtures', 'GSETTINGS_BACKEND=memory'])
