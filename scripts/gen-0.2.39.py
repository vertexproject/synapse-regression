import shutil
import asyncio

import synapse.exc as s_exc
import synapse.cortex as s_cortex

import synapse.lib.modelrev as s_modelrev

import synapse.tools.service.backup as s_backup

# (name, guid, valu) for each interval, which is set as .seen, :period, a tag and a tagprop.
BADVALUS = (
    ('inverted', '00000000000000000000000000000001', '2020,2019'),
    ('nostart', '00000000000000000000000000000002', '?,2020'),
    ('zerowidth', '00000000000000000000000000000003', '2020,2020'),
    ('unknown', '00000000000000000000000000000004', '?,?'),
)

GOODVALUS = (
    ('valid', '00000000000000000000000000000005', '2019,2020'),
    ('ongoing', '00000000000000000000000000000006', '2020,?'),
    ('instant', '00000000000000000000000000000007', '2020'),    # 1 ms wide
)

async def main():

    if s_modelrev.maxvers >= (0, 2, 39):
        mesg = f'This regression cortex MUST be generated before model revision 0.2.39, not {s_modelrev.maxvers}.'
        raise s_exc.BadVersion(mesg=mesg, curv=str(s_modelrev.maxvers))

    name = 'model-0.2.39'
    tmpdir = f'/tmp/v/{name}'
    modldir = f'cortexes/{name}'

    shutil.rmtree(tmpdir, ignore_errors=True)

    async with await s_cortex.Cortex.anit(tmpdir) as core:

        # The version check does not catch a checkout which already validates
        # interval strings, so check the type directly.
        try:
            core.model.type('ival').norm('2020,2019')
        except s_exc.BadTypeValu:
            mesg = 'This regression cortex MUST be generated with an ival type which accepts inverted strings.'
            raise s_exc.BadVersion(mesg=mesg) from None

        await core.addTagProp('window', ('ival', {}), {})
        await core.addForm('_test:ival', 'ival', {}, {})
        await core.addFormProp('it:dev:str', '_windows', ('array', {'type': 'ival'}), {})

        # One value per node, since setting an interval over another merges them.
        for name, guid, valu in BADVALUS + GOODVALUS:
            opts = {'vars': {'name': name, 'guid': guid, 'valu': valu}}
            await core.nodes('[ it:dev:str=`seen {$name}` .seen=$valu ]', opts=opts)
            await core.nodes('[ entity:relationship=$guid :period=$valu ]', opts=opts)
            await core.nodes('[ it:dev:str=`tag {$name}` +#test.$name=$valu ]', opts=opts)
            await core.nodes('[ it:dev:str=`tagprop {$name}` +#test.$name:window=$valu ]', opts=opts)

        await core.nodes('[ it:dev:str="tag notime" +#test.notime ]')

        # Primary values and array elements, which the migration only warns about.
        await core.nodes('[ _test:ival="2020,2019" ]')
        await core.nodes('[ _test:ival="2019,2020" ]')
        await core.nodes('[ it:dev:str="array inverted" :_windows=("2020,2019", "2021,2022") ]')
        await core.nodes('[ it:dev:str="array valid" :_windows=("2019,2020", "2021,2022") ]')

        # Bad values in a forked layer, on a node whose primary value is in the
        # base layer and on a node which only exists in the fork.
        await core.nodes('[ it:dev:str="fork base" ]')
        fork = await core.callStorm('''
            $view = $lib.view.get().fork()
            $view.set(name, fork00)
            return($view.iden)
        ''')
        await core.nodes('''
            it:dev:str="fork base"
            [ .seen="?,?" +#fork.inverted="2020,2019" +#fork.unknown="?,?" ]
        ''', opts={'view': fork})
        await core.nodes('[ it:dev:str="fork only" .seen="2020,2019" ]', opts={'view': fork})

        # Bad values in a layer which is then made read only. Model migrations
        # run in migration mode, so they must still repair them.
        roview = await core.callStorm('''
            $layr = $lib.layer.add()
            $view = $lib.view.add(($layr.iden,))
            $view.set(name, roview)
            return($view.iden)
        ''')
        await core.nodes('[ it:dev:str="readonly" .seen="2020,2019" +#ro.nostart="?,2020" ]', opts={'view': roview})
        await core.callStorm('''
            $view = $lib.view.get($roview)
            $lib.layer.get($view.layers.0.iden).set(readonly, $lib.true)
        ''', opts={'vars': {'roview': roview}})

    shutil.rmtree(modldir, ignore_errors=True)
    s_backup.backup(tmpdir, modldir)

    # Remove the expanded working copy; only the compact backup should remain.
    shutil.rmtree(tmpdir, ignore_errors=True)

if __name__ == '__main__':
    asyncio.run(main())
