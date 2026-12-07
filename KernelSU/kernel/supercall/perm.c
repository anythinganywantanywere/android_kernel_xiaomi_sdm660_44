#include "../include/util.h"
#include "objsec.h"

/* 4.4 compat: current_sid() does not exist here (added in 4.19).
 * current_security() is a macro in linux/cred.h returning the
 * cred's security blob, which is struct task_security_struct. */
#ifndef KSU_COMPAT_HAS_CURRENT_SID
static inline u32 current_sid(void)
{
	return ((struct task_security_struct *)current_security())->sid;
}
#endif

bool only_manager(void)
{
	return is_manager();
}

bool only_root(void)
{
	return current_uid().val == 0;
}

bool require_load_policy_perm(void)
{
	return ksu_avc_has_perm_compat(current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY, SECURITY__LOAD_POLICY,
	                               NULL) == 0;
}

bool manager_or_root(void)
{
	return current_uid().val == 0 || is_manager();
}

bool always_allow(void)
{
	return true;
}

bool allowed_for_su(void)
{
	return is_manager() || ksu_is_allow_uid_for_current(current_uid().val);

}
