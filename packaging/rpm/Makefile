PACKAGE_NAME?=	redborder-openbao

VERSION?=	$(shell git describe --abbrev=6 --tags HEAD --always | sed 's/-/_/g')

# Official OpenBao release bundled in this package; bump together with bao_version/bao_sha256 in the spec
BAO_VERSION?=	2.7.2

BUILD_NUMBER?= 1

MOCK_CONFIG?=default

RESULT_DIR?=pkgs

all: rpm


SOURCES:
	mkdir -p SOURCES

archive: SOURCES
	cd SOURCES && \
	wget -nc https://github.com/openbao/openbao/releases/download/v$(BAO_VERSION)/openbao_$(BAO_VERSION)_linux_amd64.tar.gz
	cp openbao.service SOURCES/
	cd ../../ && go mod vendor && \
	tar --exclude-vcs \
		--exclude='./rb_openbao' \
		--exclude='./packaging/rpm/SOURCES' \
		--exclude='./packaging/rpm/pkgs' \
		--transform 's/^\./$(PACKAGE_NAME)-$(VERSION)/' \
		-czf packaging/rpm/SOURCES/$(PACKAGE_NAME)-$(VERSION).tar.gz . && \
	rm -rf vendor


build_prepare: archive
	mkdir -p $(RESULT_DIR)
	rm -f $(RESULT_DIR)/$(PACKAGE_NAME)*.rpm


srpm: build_prepare
	/usr/bin/mock \
		-r $(MOCK_CONFIG) \
		--define "__version $(VERSION)" \
		--define "__release $(BUILD_NUMBER)" \
		--resultdir=$(RESULT_DIR) \
		--buildsrpm \
		--spec=$(PACKAGE_NAME).spec \
		--sources=SOURCES
	@echo "======= Source RPM now available in $(RESULT_DIR) ======="

rpm: srpm
	/usr/bin/mock \
		-r $(MOCK_CONFIG) \
		--define "__version $(VERSION)"\
		--define "__release $(BUILD_NUMBER)"\
		--resultdir=$(RESULT_DIR) \
		--rebuild $(RESULT_DIR)/$(PACKAGE_NAME)*.src.rpm
	@echo "======= Binary RPMs now available in $(RESULT_DIR) ======="

clean:
	rm -rf SOURCES pkgs

distclean: clean
	rm -f build.log root.log state.log available_pkgs installed_pkgs \
		*.rpm *.tar.gz
