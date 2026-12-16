Name: setjoin
Version: %{product_version}
Release: 1
Summary: Setjoin unified server and matching operator tools
License: PolyForm-Noncommercial-1.0.0
Source0: payload.tar.gz
Requires: bash, python3, systemd
# The signed byte inventory must survive packaging unchanged.
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none
%global _binary_filedigest_algorithm 8

%description
Immutable application generation for the Setjoin host lifecycle controller.

%install
dest=%{buildroot}/usr/lib/setjoin/packages/%{version}-%{product_arch}
mkdir -p "$dest"
tar -xzf %{SOURCE0} -C "$dest"

%post
exec /usr/local/lib/setjoin/package-postinstall.sh /usr/lib/setjoin/packages/%{version}-%{product_arch}

%files
%defattr(-,root,root,-)
/usr/lib/setjoin/packages/%{version}-%{product_arch}
