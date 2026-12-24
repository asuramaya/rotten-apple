// The laptop's batteries and charger, for the guest's own ACPI drivers. dom0
// keeps the values in a page of the guest's memory: see
// crates/devmodel/src/power.rs, which must agree with this file.
//
// After a change: iasl -p guest_power guest_power.asl
DefinitionBlock ("", "SSDT", 2, "ROTTEN", "POWER", 1)
{
    Scope (\_SB)
    {
        // Tell the guest to put nothing else at that address.
        Device (RAPM)
        {
            Name (_HID, EisaId ("PNP0C02"))
            Name (_UID, "ROTTENAPPLE")
            Name (_CRS, ResourceTemplate () { Memory32Fixed (ReadWrite, 0xF0200000, 0x1000) })
        }

        OperationRegion (RAPP, SystemMemory, 0xF0200000, 0x40)
        Field (RAPP, DWordAcc, NoLock, Preserve) { RAMG, 32, RAAC, 32 }

        // Without the page every read gives ones, and there is no such device.
        Method (RASA, 0) { Return (LEqual (RAMG, 0x57505241)) }

        Method (RAST, 1, Serialized)
        {
            If (LNot (RASA ())) { Return (0) }
            OperationRegion (BATR, SystemMemory, Add (0xF0200040, Multiply (Arg0, 0x40)), 0x40)
            Field (BATR, DWordAcc, NoLock, Preserve) { PRES, 32 }
            If (PRES) { Return (0x1F) }
            Return (0)
        }

        Method (RAIX, 1, Serialized)
        {
            OperationRegion (BATR, SystemMemory, Add (0xF0200040, Multiply (Arg0, 0x40)), 0x40)
            Field (BATR, DWordAcc, NoLock, Preserve)
            {
                PRES, 32, UNIT, 32, DCAP, 32, FCAP, 32, DVOL, 32, STAT, 32, RATE, 32, REMC, 32, VOLT, 32, CYCL, 32,
                MODL, 128
            }
            Name (INFO, Package ()
            {
                0, 0, 0, 0, 1, 0, 0, 0, 0, 100000, 0xFFFFFFFF, 0xFFFFFFFF, 1000, 1000, 1, 1, "", "", "LION", ""
            })
            Store (UNIT, Index (INFO, 1))
            Store (DCAP, Index (INFO, 2))
            Store (FCAP, Index (INFO, 3))
            Store (DVOL, Index (INFO, 5))
            Store (Divide (FCAP, 10), Index (INFO, 6)) // low
            Store (Divide (FCAP, 25), Index (INFO, 7)) // very low
            Store (CYCL, Index (INFO, 8))
            Store (ToString (MODL, 16), Index (INFO, 16))
            Return (INFO)
        }

        Method (RABS, 1, Serialized)
        {
            OperationRegion (BATR, SystemMemory, Add (0xF0200040, Multiply (Arg0, 0x40)), 0x40)
            Field (BATR, DWordAcc, NoLock, Preserve)
            {
                PRES, 32, UNIT, 32, DCAP, 32, FCAP, 32, DVOL, 32, STAT, 32, RATE, 32, REMC, 32, VOLT, 32
            }
            Name (NOWS, Package () { 0, 0, 0, 0 })
            Store (STAT, Index (NOWS, 0))
            Store (RATE, Index (NOWS, 1))
            Store (REMC, Index (NOWS, 2))
            Store (VOLT, Index (NOWS, 3))
            Return (NOWS)
        }

        Device (AC)
        {
            Name (_HID, "ACPI0003")
            Name (_PCL, Package () { \_SB })
            Method (_STA) { If (RASA ()) { Return (0x0F) } Return (0) }
            Method (_PSR) { Return (RAAC) }
        }
        Device (BAT0)
        {
            Name (_HID, EisaId ("PNP0C0A"))
            Name (_UID, 0)
            Name (_PCL, Package () { \_SB })
            Method (_STA) { Return (RAST (0)) }
            Method (_BIX) { Return (RAIX (0)) }
            Method (_BST) { Return (RABS (0)) }
        }
        Device (BAT1)
        {
            Name (_HID, EisaId ("PNP0C0A"))
            Name (_UID, 1)
            Name (_PCL, Package () { \_SB })
            Method (_STA) { Return (RAST (1)) }
            Method (_BIX) { Return (RAIX (1)) }
            Method (_BST) { Return (RABS (1)) }
        }
    }
}
