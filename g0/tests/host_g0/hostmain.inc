#include "s8.inc"
#include "bus.inc"
int main(int argc, char **argv) {
    (void)argc; (void)argv;
    setvbuf(stdout, NULL, _IONBF, 0);
#ifdef FAV_PRESS   /* the U375's rule: its own scenarios, then the raw attacker */
    fake_gpioa.ODR |= GPIO_PIN_8;
    s17_press(); s13_bus(); s8_raw();
    printf(fails ? "\n%d FAILED\n" : "\nall passed\n", fails);
    return fails != 0;
#endif
    if (getenv("S8ONLY")) { h_flash_init(); s8_raw(); return fails != 0; }   /* raw attacker only (s8.inc) */
    s1_doors();
    s2_seed_swap(1);   /* G0 v21 (#53): SETKEYS only while the door is UNSET */
    s5_arm_by_daily();
    s6_unset_window();
    s9_rdp();
    s10_se_read();
    s11_try_log();
    s12_backup_door();
    s13_bus();
    s14_setkeys_live();
    s15_lying_se();
    s16_budget_and_wipe();
    extra_scenarios();
    printf(fails ? "\n%d FAILED\n" : "\nall passed\n", fails);
    return fails != 0;
}
