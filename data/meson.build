install_data(
    'oculus.urls',
    install_dir: sysconfdir / 'debuginfod'
)
install_data(
    'oculus-debuginfod.sh',
    install_dir: sysconfdir / 'profile.d'
)
unit_dir = prefix / 'lib' / 'systemd' / 'system'
install_data('oculus-debuginfod.socket', install_dir: unit_dir)
configure_file(
    input: 'oculus-debuginfod.service.in',
    output: 'oculus-debuginfod.service',
    configuration: {'libexecdir': libexecdir},
    install_dir: unit_dir
)
