include $(top_srcdir)/Makefile.am.common

.NOTPARALLEL:

noinst_DATA = \
	an2ln-db.txt \
	kdc-tester4.json \
	krb5.conf \
	krb5-kcm.conf \
	krb5-cccol.conf \
	krb5-authz.conf \
	krb5-authz2.conf \
	krb5-canon.conf \
	krb5-canon2.conf \
	krb5-hdb-mitdb.conf \
	krb5-weak.conf \
	krb5-pkinit.conf \
	krb5-bx509.conf \
	krb5-httpkadmind.conf \
	krb5-pkinit-win.conf \
	krb5-master2.conf \
	krb5-slave2.conf \
	krb5-slave.conf

check_SCRIPTS = $(SCRIPT_TESTS) 

check_PROGRAMS = timed-exec udp-sink kcm-opcodes

kcm_opcodes_CPPFLAGS = $(AM_CPPFLAGS) -I$(top_srcdir)/lib/krb5 \
	-I$(top_srcdir)/lib/ipc
kcm_opcodes_LDADD = ../../lib/ipc/libheim-ipcc.la $(LDADD)

SCRIPT_TESTS = \
	check-authz \
	check-canon \
	check-cc \
	check-delegation \
	check-fast \
	check-kadmin \
	check-ktutil \
	check-hdb-mitdb \
	check-kdc \
	check-kdc-weak \
	check-kpasswdd \
	check-mit-kdc \
	check-old-heimdal-kdc \
	check-old-heimdal-client \
	check-pkinit \
	check-bx509 \
	check-httpkadmind \
	check-iprop \
	check-referral \
	check-socks \
	check-tester \
	check-uu

TESTS = $(SCRIPT_TESTS)

port = 11088
admport = 11089
admport2 = 11090
pwport = 11091
restport = 11092
restport2 = 11093
ipropport = 11094
ipropport2 = 11095
fallback_port = 11096
pkinit_ticket_max_life_from_cert = 0

if HAVE_DLOPEN
do_dlopen = -e 's,[@]DLOPEN[@],true,g'
else
do_dlopen = -e 's,[@]DLOPEN[@],false,g'
endif

do_subst = $(heim_verbose)sed $(do_dlopen) \
	-e 's,[@]env_setup[@],$(abs_top_builddir)/tests/bin/setup-env,g' \
	-e 's,[@]top_srcdir[@],$(abs_top_srcdir),g' \
	-e 's,[@]srcdir[@],$(abs_srcdir),g' \
	-e 's,[@]port[@],$(port),g' \
	-e 's,[@]admport[@],$(admport),g' \
	-e 's,[@]admport2[@],$(admport2),g' \
	-e 's,[@]bx509port[@],$(restport),g' \
	-e 's,[@]restport[@],$(restport),g' \
	-e 's,[@]restport2[@],$(restport2),g' \
	-e 's,[@]pwport[@],$(pwport),g' \
	-e 's,[@]ipropport[@],$(ipropport),g' \
	-e 's,[@]ipropport2[@],$(ipropport2),g' \
	-e 's,[@]fallback_port[@],$(fallback_port),g' \
	-e 's,[@]objdir[@],$(abs_top_builddir)/tests/kdc,g' \
	-e 's,[@]top_builddir[@],$(abs_top_builddir),g' \
	-e 's,[@]db_type[@],$(db_type),g' \
	-e 's,[@]max_life_from_cert[@],$(pkinit_ticket_max_life_from_cert),g' \
        -e 's,[@]ENABLE_AFS_STRING_TO_KEY[@],$(ENABLE_AFS_STRING_TO_KEY),' \
        -e 's,[@]ENABLE_AFS_STRING_TO_KEY[@],$(ENABLE_AFS_STRING_TO_KEY),' \
	-e 's,[@]EGREP[@],$(EGREP),g' \
	-e 's,[@]MITKRB5[@],$(MITKRB5),g' \
	-e 's,[@]OLD_HEIMDAL[@],$(OLD_HEIMDAL),g' \
	-e 's,[@]OPENSSL_PKCS11_PROVIDER[@],$(OPENSSL_PKCS11_PROVIDER),g'

chmod = chmod

LDADD = ../../lib/krb5/libkrb5.la $(LIB_roken)

check-authz: check-authz.in Makefile krb5-authz.conf krb5-authz2.conf
	$(do_subst) < $(srcdir)/check-authz.in > check-authz.tmp && \
	$(chmod) +x check-authz.tmp && \
	mv check-authz.tmp check-authz

check-canon: check-canon.in Makefile krb5-canon.conf krb5-canon2.conf
	$(do_subst) < $(srcdir)/check-canon.in > check-canon.tmp && \
	$(chmod) +x check-canon.tmp && \
	mv check-canon.tmp check-canon

check-cc: check-cc.in Makefile
	$(do_subst) < $(srcdir)/check-cc.in > check-cc.tmp && \
	$(chmod) +x check-cc.tmp && \
	mv check-cc.tmp check-cc

check-delegation: check-delegation.in Makefile
	$(do_subst) < $(srcdir)/check-delegation.in > check-delegation.tmp && \
	$(chmod) +x check-delegation.tmp && \
	mv check-delegation.tmp check-delegation

check-hdb-mitdb: check-hdb-mitdb.in Makefile krb5-hdb-mitdb.conf
	$(do_subst) < $(srcdir)/check-hdb-mitdb.in > check-hdb-mitdb.tmp && \
	$(chmod) +x check-hdb-mitdb.tmp && \
	mv check-hdb-mitdb.tmp check-hdb-mitdb

check-fast: check-fast.in Makefile
	$(do_subst) < $(srcdir)/check-fast.in > check-fast.tmp && \
	$(chmod) +x check-fast.tmp && \
	mv check-fast.tmp check-fast

check-kdc: check-kdc.in Makefile timed-exec udp-sink
	$(do_subst) < $(srcdir)/check-kdc.in > check-kdc.tmp && \
	$(chmod) +x check-kdc.tmp && \
	mv check-kdc.tmp check-kdc

check-kdc-weak: check-kdc krb5-weak.conf check-kdc-weak.in Makefile
	$(do_subst) < $(srcdir)/check-kdc-weak.in > check-kdc-weak.tmp && \
	$(chmod) +x check-kdc-weak.tmp && \
	mv check-kdc-weak.tmp check-kdc-weak

check-tester: check-tester.in kdc-tester4.json kdc-tester5.json \
	kdc-tester6.json Makefile
	$(do_subst) < $(srcdir)/check-tester.in > check-tester.tmp && \
	$(chmod) +x check-tester.tmp && \
	mv check-tester.tmp check-tester

check-kinit: check-kinit.in Makefile
	$(do_subst) < $(srcdir)/check-kinit.in > check-kinit.tmp && \
	$(chmod) +x check-kinit.tmp && \
	mv check-kinit.tmp check-kinit

check-kadmin: check-kadmin.in Makefile
	$(do_subst) < $(srcdir)/check-kadmin.in > check-kadmin.tmp && \
	$(chmod) +x check-kadmin.tmp && \
	mv check-kadmin.tmp check-kadmin

check-ktutil: check-ktutil.in Makefile
	$(do_subst) < $(srcdir)/check-ktutil.in > check-ktutil.tmp && \
	$(chmod) +x check-ktutil.tmp && \
	mv check-ktutil.tmp check-ktutil

check-uu: check-uu.in Makefile
	$(do_subst) < $(srcdir)/check-uu.in > check-uu.tmp && \
	$(chmod) +x check-uu.tmp && \
	mv check-uu.tmp check-uu

check-mit-kdc: check-mit-kdc.in Makefile
	$(do_subst) < $(srcdir)/check-mit-kdc.in > check-mit-kdc.tmp && \
	$(chmod) +x check-mit-kdc.tmp && \
	mv check-mit-kdc.tmp check-mit-kdc

check-old-heimdal-kdc: check-old-heimdal-kdc.in Makefile krb5.conf
	$(do_subst) < $(srcdir)/check-old-heimdal-kdc.in > check-old-heimdal-kdc.tmp && \
	$(chmod) +x check-old-heimdal-kdc.tmp && \
	mv check-old-heimdal-kdc.tmp check-old-heimdal-kdc

check-old-heimdal-client: check-old-heimdal-client.in Makefile
	$(do_subst) < $(srcdir)/check-old-heimdal-client.in > check-old-heimdal-client.tmp && \
	$(chmod) +x check-old-heimdal-client.tmp && \
	mv check-old-heimdal-client.tmp check-old-heimdal-client

check-pkinit: check-pkinit.in Makefile krb5-pkinit.conf krb5-pkinit2.conf
	$(do_subst) < $(srcdir)/check-pkinit.in > check-pkinit.tmp && \
	$(chmod) +x check-pkinit.tmp && \
	mv check-pkinit.tmp check-pkinit

check-bx509: check-bx509.in Makefile krb5-bx509.conf
	$(do_subst) < $(srcdir)/check-bx509.in > check-bx509.tmp && \
	$(chmod) +x check-bx509.tmp && \
	mv check-bx509.tmp check-bx509

check-httpkadmind: check-httpkadmind.in Makefile krb5-httpkadmind.conf
	$(do_subst) < $(srcdir)/check-httpkadmind.in > check-httpkadmind.tmp && \
	$(chmod) +x check-httpkadmind.tmp && \
	mv check-httpkadmind.tmp check-httpkadmind

check-iprop: check-iprop.in Makefile krb5.conf krb5-master2.conf krb5-slave.conf krb5-slave2.conf
	$(do_subst) < $(srcdir)/check-iprop.in > check-iprop.tmp && \
	$(chmod) +x check-iprop.tmp && \
	mv check-iprop.tmp check-iprop

check-referral: check-referral.in Makefile
	$(do_subst) < $(srcdir)/check-referral.in > check-referral.tmp && \
	$(chmod) +x check-referral.tmp && \
	mv check-referral.tmp check-referral

check-socks: check-socks.in Makefile
	$(do_subst) < $(srcdir)/check-socks.in > check-socks.tmp && \
	$(chmod) +x check-socks.tmp && \
	mv check-socks.tmp check-socks

check-kpasswdd: check-kpasswdd.in Makefile
	$(do_subst) < $(srcdir)/check-kpasswdd.in > check-kpasswdd.tmp && \
	$(chmod) +x check-kpasswdd.tmp && \
	mv check-kpasswdd.tmp check-kpasswdd

kdc-tester4.json: kdc-tester4.json.in Makefile
	$(do_subst) < $(srcdir)/kdc-tester4.json.in > kdc-tester4.json.tmp && \
	mv kdc-tester4.json.tmp kdc-tester4.json

krb5.conf: krb5.conf.in Makefile
	$(do_subst) \
	   -e 's,[@]WEAK[@],false,g' \
	   -e 's,[@]dk[@],,g' \
	   -e 's,[@]messages[@],messages,g' \
	   -e 's,[@]ipropstats[@],iprop-stats,g' \
	   -e 's,[@]signalsocket[@],signal,g' \
	   -e 's,[@]kdc[@],,g' < $(srcdir)/krb5.conf.in > krb5.conf.tmp && \
	mv krb5.conf.tmp krb5.conf

krb5-kcm.conf: krb5-kcm.conf.in Makefile
	$(do_subst) \
	   -e 's,[@]WEAK[@],false,g' \
	   -e 's,[@]dk[@],,g' \
	   -e 's,[@]kdc[@],,g' < $(srcdir)/krb5-kcm.conf.in > krb5-kcm.conf.tmp && \
	mv krb5-kcm.conf.tmp krb5-kcm.conf

krb5-cccol.conf: krb5-cccol.conf.in Makefile
	$(do_subst) \
	   -e 's,[@]WEAK[@],false,g' \
	   -e 's,[@]dk[@],,g' \
	   -e 's,[@]kdc[@],,g' < $(srcdir)/krb5-cccol.conf.in > krb5-cccol.conf.tmp && \
	mv krb5-cccol.conf.tmp krb5-cccol.conf

krb5-authz.conf: krb5-authz.conf.in Makefile
	$(do_subst) < $(srcdir)/krb5-authz.conf.in > krb5-authz.conf.tmp && \
	mv krb5-authz.conf.tmp krb5-authz.conf

krb5-authz2.conf: krb5-authz2.conf.in Makefile
	$(do_subst) < $(srcdir)/krb5-authz2.conf.in > krb5-authz2.conf.tmp && \
	mv krb5-authz2.conf.tmp krb5-authz2.conf

krb5-canon.conf: krb5-canon.conf.in Makefile
	$(do_subst) \
	   -e 's,[@]WEAK[@],false,g' \
	   -e 's,[@]dk[@],,g' \
	   -e 's,[@]kdc[@],,g' < $(srcdir)/krb5-canon.conf.in > krb5-canon.conf.tmp && \
	mv krb5-canon.conf.tmp krb5-canon.conf

krb5-canon2.conf: krb5-canon2.conf.in Makefile
	$(do_subst) \
	   -e 's,[@]WEAK[@],false,g' \
	   -e 's,[@]dk[@],,g' \
	   -e 's,[@]kdc[@],,g' < $(srcdir)/krb5-canon2.conf.in > krb5-canon2.conf.tmp && \
	mv krb5-canon2.conf.tmp krb5-canon2.conf

krb5-hdb-mitdb.conf: krb5-hdb-mitdb.conf.in Makefile
	$(do_subst) \
	   -e 's,[@]WEAK[@],false,g' \
	   -e 's,[@]dk[@],,g' \
	   -e 's,[@]kdc[@],,g' < $(srcdir)/krb5-hdb-mitdb.conf.in > krb5-hdb-mitdb.conf.tmp && \
	mv krb5-hdb-mitdb.conf.tmp krb5-hdb-mitdb.conf

krb5-weak.conf: krb5.conf.in Makefile
	$(do_subst) \
	   -e 's,[@]WEAK[@],true,g' \
           -e 's,[@]dk[@],default_keys = aes256-cts-hmac-sha1-96:pw-salt aes256-cts-hmac-sha384-192:pw-salt,g' \
	   -e 's,[@]messages[@],messages,g' \
	   -e 's,[@]signalsocket[@],signal,g' \
	   -e 's,[@]ipropstats[@],iprop-stats,g' \
	   -e 's,[@]kdc[@],,g' < $(srcdir)/krb5.conf.in > krb5-weak.conf.tmp && \
	mv krb5-weak.conf.tmp krb5-weak.conf

krb5-slave.conf: krb5.conf.in Makefile
	$(do_subst) \
	   -e 's,[@]WEAK[@],true,g' \
	   -e 's,[@]dk[@],,g' \
	   -e 's,[@]messages[@],messages,g' \
	   -e 's,[@]signalsocket[@],signal2,g' \
	   -e 's,[@]ipropstats[@],iprop-stats,g' \
	   -e 's,[@]kdc[@],.slave,g' < $(srcdir)/krb5.conf.in > krb5-slave.conf.tmp && \
	mv krb5-slave.conf.tmp krb5-slave.conf

krb5-master2.conf: krb5.conf.in Makefile
	$(do_subst) \
	   -e 's,[@]WEAK[@],true,g' \
	   -e 's,[@]dk[@],,g' \
	   -e 's,[@]messages[@],messages2,g' \
	   -e 's,[@]signalsocket[@],signal2,g' \
	   -e 's,[@]ipropstats[@],iprop-stats2,g' \
	   -e 's,[@]kdc[@],.slave,g' < $(srcdir)/krb5.conf.in > krb5-master2.conf.tmp && \
	mv krb5-master2.conf.tmp krb5-master2.conf

krb5-slave2.conf: krb5.conf.in Makefile
	$(do_subst) \
	   -e 's,[@]WEAK[@],true,g' \
	   -e 's,[@]dk[@],,g' \
	   -e 's,[@]messages[@],messages2,g' \
	   -e 's,[@]signalsocket[@],signal3,g' \
	   -e 's,[@]ipropstats[@],iprop-stats2,g' \
	   -e 's,[@]kdc[@],.slave2,g' < $(srcdir)/krb5.conf.in > krb5-slave2.conf.tmp && \
	mv krb5-slave2.conf.tmp krb5-slave2.conf

krb5-pkinit.conf: krb5-pkinit.conf.in Makefile
	$(do_subst) -e 's,[@]w2k[@],no,g' < $(srcdir)/krb5-pkinit.conf.in > krb5-pkinit.conf.tmp && \
	mv krb5-pkinit.conf.tmp krb5-pkinit.conf

krb5-pkinit2.conf : pkinit_ticket_max_life_from_cert = 30d

krb5-pkinit2.conf: krb5-pkinit.conf.in Makefile
	$(do_subst) -e 's,[@]w2k[@],no,g' < $(srcdir)/krb5-pkinit.conf.in > krb5-pkinit2.conf.tmp && \
	mv krb5-pkinit2.conf.tmp krb5-pkinit2.conf

krb5-bx509.conf: krb5-bx509.conf.in Makefile
	$(do_subst) -e 's,[@]w2k[@],no,g' < $(srcdir)/krb5-bx509.conf.in > krb5-bx509.conf.tmp && \
	mv krb5-bx509.conf.tmp krb5-bx509.conf

krb5-httpkadmind.conf: krb5-httpkadmind.conf.in Makefile
	$(do_subst) -e 's,[@]w2k[@],no,g' < $(srcdir)/krb5-httpkadmind.conf.in > krb5-httpkadmind.conf.tmp && \
	mv krb5-httpkadmind.conf.tmp krb5-httpkadmind.conf

krb5-pkinit-win.conf: krb5-pkinit.conf.in Makefile
	$(do_subst) -e 's,[@]w2k[@],yes,g' < $(srcdir)/krb5-pkinit.conf.in > krb5-pkinit-win.conf.tmp && \
	mv krb5-pkinit-win.conf.tmp krb5-pkinit-win.conf

clean: clean-am
	rm -rf cc_dir authz_dir

CLEANFILES= \
	$(TESTS) \
	*.crt \
	*.der \
	*.log \
	*.pem \
	*.pid \
	*.tmp \
	acache.krb5 \
	barpassword \
	ca.crt \
	cache.krb5 \
	cache2.krb5 \
	client-cache \
	curlheaders \
	current-db* \
	current.log* \
	extracted_config \
	extracted_keytab* \
	foopassword \
	foopassword.rkpty \
	iprop-stats \
	iprop-stats2 \
	iprop.keytab \
	ipropd.dumpfile \
	kdc-tester4.json \
	krb5-tester-fast.conf \
	krb5-authz.conf \
	krb5-authz2.conf \
	krb5-canon.conf \
	krb5-canon2.conf \
	krb5-cc.conf \
	krb5-cccol.conf \
	krb5-hdb-mitdb.conf \
	krb5-master2.conf \
	krb5-pkinit-win.conf \
	krb5-pkinit.conf \
	krb5-pkinit-no-kx509.conf \
	krb5-pkinit2.conf \
	krb5-bx509.conf \
	krb5-httpkadmind.conf \
	krb5-slave2.conf \
	krb5-slave.conf \
	krb5-socks.conf \
	krb5-weak.conf \
	krb5.conf \
	krb5.conf.keys \
	kt \
	leaks-log \
	localname \
	malloc-log \
	malloc-log-master \
	malloc-log-slave \
	messages.log2 \
	negotiate-token \
	notfoopassword \
	o2cache.krb5 \
	ocache.krb5 \
	out-log \
	req \
	response-headers \
	sdb \
	server.keytab \
	signal \
	socksdrawer.out \
	signal2 \
	signal3 \
	tempfile \
	test-rc-file.rc \
	ukt \
	uuserver.log

EXTRA_DIST = \
	NTMakefile \
	an2ln-db.txt \
	check-authz.in \
	check-bx509.in \
	check-canon.in \
	check-cc.in \
	check-delegation.in \
	check-fast.in \
	check-hdb-mitdb.in \
	check-httpkadmind.in \
	check-iprop.in \
	check-kadmin.in \
	check-ktutil.in \
	check-kdc-weak.in \
	check-kdc.in \
	check-kinit.in \
	check-kpasswdd.in \
	check-mit-kdc.in \
	check-old-heimdal-kdc.in \
	check-old-heimdal-client.in \
	check-pkinit.in \
	check-referral.in \
	check-socks.in \
	check-tester.in \
	check-uu.in \
	donotexists.txt \
	hdb-mitdb \
	hdb-mitdb.kadm5 \
	hdb-mitdb.mkey \
	heimdal.acl \
	iprop-acl \
	k5login/foo \
	k5login/mapped_user1 \
	kdc-tester1.json \
	kdc-tester2.json \
	kdc-tester3.json \
	kdc-tester4.json.in \
	kdc-tester5.json \
	kdc-tester6.json \
	krb5-authz.conf.in \
	krb5-authz2.conf.in \
	krb5-bx509.conf.in \
	krb5-canon.conf.in \
	krb5-canon2.conf.in \
	krb5-cccol.conf.in \
	krb5-hdb-mitdb.conf.in \
	krb5-httpkadmind.conf.in \
	krb5-pkinit.conf.in \
	krb5.conf.in \
	krb5.conf.keys.in \
	leaks-kill.sh \
	pki-mapping \
	uuserver.txt \
	wait-kdc.sh
