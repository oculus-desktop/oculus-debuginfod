project(
    'oculus-debuginfod',
    'vala', 'c',
    version: '27.0',
    meson_version: '>= 0.61'
)

prefix = get_option('prefix')
datadir = prefix / get_option('datadir')
libexecdir = prefix / get_option('libexecdir')
sysconfdir = get_option('sysconfdir')

add_project_arguments('-DConfig_DATADIR="@0@"'.format(datadir), language: 'c')

config_vapi = meson.current_source_dir() / 'src' / 'config.vapi'

daemon_deps = [
    dependency('gio-2.0', version: '>=2.74'),
    dependency('gio-unix-2.0'),
    dependency('json-glib-1.0'),
    dependency('libsoup-3.0'),
    dependency('libarchive'),
    meson.get_compiler('vala').find_library('posix'),
]

daemon = executable(
    'oculus-debuginfod',
    'src/artifact.vala',
    'src/cache.vala',
    'src/main.vala',
    'src/registry.vala',
    'src/server.vala',
    config_vapi,
    dependencies: daemon_deps,
    install: true,
    install_dir: libexecdir
)

# The public halves of the keys that sign the symbols; gpgv wants them binary (keys/README.md)
install_data(
    'keys/oculus-packages.gpg',
    'keys/oculus-apps.gpg',
    install_dir: datadir / 'oculus-debuginfod' / 'keys'
)

subdir('data')
subdir('tests')

test(
    'end-to-end',
    find_program('tests/test_end_to_end.py'),
    args: [daemon],
    timeout: 600
)
