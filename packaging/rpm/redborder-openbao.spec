%global bao_version 2.7.2
%global bao_sha256  582b1f3c2fdc5afd443b2d57a225ef654de75adea609fdb66731fd582a9cbc96

Name:    redborder-openbao
Version: %{__version}
Release: %{__release}%{?dist}

License: GNU AGPLv3
URL: https://github.com/redBorder/redborder-openbao
Source0: %{name}-%{version}.tar.gz
# Official OpenBao release binary (downloaded by packaging/rpm/Makefile); its sha256 is checked in %%prep
Source1: openbao_%{bao_version}_linux_amd64.tar.gz
Source2: openbao.service

BuildRequires: golang
BuildRequires: systemd-rpm-macros
Requires: systemd
# Replaces the separate openbao package; replacing it once stops openbao: unseal afterwards.
Obsoletes: openbao
Provides: bundled(openbao) = %{bao_version}

Summary: OpenBao for redborder managers: the official bao binary (no default config) and rb_openbao

%description
%{summary}

%global debug_package %{nil}

%prep
echo "%{bao_sha256}  %{SOURCE1}" | sha256sum -c -
%setup -qn %{name}-%{version}
tar xzf %{SOURCE1} bao

%build
# Modules are vendored into the source tarball: mock builds without network.
go build -mod=vendor -trimpath -ldflags "-X main.Version=%{version}" -o rb_openbao ./cmd/rb_openbao

%install
install -D -m 0755 rb_openbao %{buildroot}/usr/bin/rb_openbao
install -D -m 0644 packaging/rpm/scan-exceptions %{buildroot}/etc/rb_openbao/scan-exceptions
install -D -m 0755 bao %{buildroot}/usr/bin/bao
install -D -m 0644 %{SOURCE2} %{buildroot}/usr/lib/systemd/system/openbao.service
install -d -m 0750 %{buildroot}/etc/openbao

%pre
getent group openbao >/dev/null || groupadd -r openbao
getent passwd openbao >/dev/null || \
    useradd -r -g openbao -d /var/lib/openbao -s /sbin/nologin -c "OpenBao secrets manager" openbao
exit 0

%post
%systemd_post openbao.service

%preun
%systemd_preun openbao.service

%postun
# No restart on upgrade: a restart seals the node. Restart by hand, then rb_openbao unseal.
%systemd_postun openbao.service

%files
/usr/bin/rb_openbao
/usr/bin/bao
/usr/lib/systemd/system/openbao.service
%dir %attr(0750, root, openbao) /etc/openbao
%dir /etc/rb_openbao
%config(noreplace) /etc/rb_openbao/scan-exceptions

%changelog
* Tue Nov 17 2026 Nils Verschaeve <nverschaeve@redborder.com>
- bundle the official OpenBao %{bao_version} binary and its unit (replaces the separate openbao package)
* Thu Nov 05 2026 Nils Verschaeve <nverschaeve@redborder.com>
- first spec version: init, show-key, unseal, agent-login
