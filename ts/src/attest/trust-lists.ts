/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

// GENERATED from proto/go/attest/releases.go and bootchain.go. Do not edit.
//
// The Go lists are the single source. Regenerate with:
//   cd proto/go && go test ./attest -run TestTrustListTwinVectors -update-trust-lists
//
// Each function returns a fresh array, as the Go functions return a fresh
// slice: callers append to these when they build a policy, and a shared backing
// array would let one embedder's change reach the next.

export function trustedComposeSkeletons(): string[] {
    return [
        'ae96010a910e273e7884849eed31f347ef578f971ec2d8054becd02106242572',
        '2e4b9acc49e6daef45fb071a3a396e0d9a528fac15b9ea1bdd21e62335f59278',
        'ea8af51f03b9334a13f2ffd6db3aa09993776afc40c1b7bb2955a441157614d4',
        '62ed4839c902ac52a11ae8a5d0cf3e1e7899f85f249215d41a9d97c600b3c68b',
        '965467d015d5c27cde5b2573f8cecf67f6637cec79c28bb0afe54804b2c1bb5f',
        '6ec023cf3ec32ccdc4a00242bf76458174ea46c54f56c11d1a3fc2625f74a1bb',
        '42febe5c21352af69c14ffeed4620442d8856c72c5e5d3cb94ccd3d8b5115514',
        '7bafa7df128c1c176c00f9bc20c2e079931596b782167087ca3888cddcde3b80',
        '85a744453fe36a7715a1dafaef30078a3763841b62ea8508c6075aa70c77c094',
        '0a828510c8b50488ee985903ec171dd67db0c9d29d9301cfbe9fcc963c76bc95',
    ]
}

export function trustedNodeImages(): string[] {
    return [
        'ghcr.io/txnlab/zs-node@sha256:e9b6c927265197ce8bcd9234d852ab2d4ad8f2166434487835260cc7a519baaf',
        'ghcr.io/txnlab/zs-node@sha256:5d6062da1ba20913d06c187bb789eeb0d77759efee71fc68d27f6638e9aba757',
        'ghcr.io/txnlab/zs-node@sha256:3fc0c4f37fb2bfb0b7f50889f2a458047adab3a251352c5fb7f222f12de12b2c',
        'ghcr.io/txnlab/zs-node@sha256:878292a99694f1c5a882b732eaa19a71c76abefeccb4f1f159ae324489dfff62',
        'ghcr.io/txnlab/zs-node@sha256:19f2fc41c5407a92b8fe7d28084b74160b18755219a5404e57ad232f853def01',
        'ghcr.io/txnlab/zs-node@sha256:048fa6936e638286821dec7485b6faa39c965d71e9b8df550c20f71e2ab950a9',
        'ghcr.io/txnlab/zs-node@sha256:87ab8093d7a516a8a39dd29c31c8c05c03a4863d1ddbf4059598f2937012ceeb',
        'ghcr.io/txnlab/zs-node@sha256:41fefcfefd0d235226d22bd75d11a743b0d13d706191b48a71fef889343a50c9',
        'ghcr.io/txnlab/zs-node@sha256:6127236d703cc36dc541d8e8bbe0ec86cabf01204d9af78af334c2370f17bfd3',
        'ghcr.io/txnlab/zs-node@sha256:d3512188c73fae0bc68764e6be580cfd970701318098a83ae1dac521f6669243',
        'ghcr.io/txnlab/zs-node@sha256:3069cc0ee3cdfdf249172147eea274de456f033e7d7d74f88cefb58b466d0f8e',
        'ghcr.io/txnlab/zs-node@sha256:aa7cb1b7bb8514e0c15dfacfdef4ec409f7ff7f7356b28beb2fbbfa2a91d6a99',
        'ghcr.io/txnlab/zs-node@sha256:c121377681c75c6b75fc896c9614896294f2e0498a7d06a8317320ca0c9f2815',
        'ghcr.io/txnlab/zs-node@sha256:431196b2d5310556a696eeb344ee4f8f617124c82a30f3a01942a20d1ae306ae',
        'ghcr.io/txnlab/zs-node@sha256:ccac4239e39f9a9dbfe3c4a82a17210f63128ebfd748bde92bd73dac32708811',
        'ghcr.io/txnlab/zs-node@sha256:c8b5247c6f17517c6629496dade91beb31362a36c9495734a1da18cd45be3a50',
        'ghcr.io/txnlab/zs-node@sha256:1d25580d6f13455a3b5886b09ae73491d3b5a3511302aad4cf57ff61422ec855',
        'ghcr.io/txnlab/zs-node@sha256:df3b41b48a1c97ae3571018dc2dd3947d3b3195bcfccab9ddc1cbd759ea5f56b',
        'ghcr.io/txnlab/zs-node@sha256:bc259d65a42b18bcd07ee5abf0b4db71b95d9fe0c79957012221e0a4bc7da90b',
        'ghcr.io/txnlab/zs-node@sha256:98407a0991f1761854bbdbf0b156b69f7429b724502d3c3b68c108c101085e68',
        'ghcr.io/txnlab/zs-node@sha256:825908c7c8ace5d5f5c4fb59e37f7aeb2f46b0f163b9001a1905e475d3587db0',
        'ghcr.io/txnlab/zs-node@sha256:21ab716c6da1ed54c1900801953403f701bb18279ebac1ed444d8f31cc72b465',
        'ghcr.io/txnlab/zs-node@sha256:f5de8598d10f3470aed7b4154956730322eae8b73e2ac311561c6843d1960cb0',
        'ghcr.io/txnlab/zs-node@sha256:cad1953aa05a711309e8609de78ae1dcabdff7102e2c89940f9086b5f1369a3c',
        'ghcr.io/txnlab/zs-node@sha256:6a923b79998b94d64b5c3ae7e4c3578c5c7b9590383c234cc7a6525c547019f1',
        'ghcr.io/txnlab/zs-node@sha256:9d388f61c5781ccd23fe51db8b8fcf695e15e65e33ac0cbc157f4b09bb879352',
        'ghcr.io/txnlab/zs-node@sha256:33b83f803be1823d251cae8f12d594da11db3d1d4c7372b884ae0f39fb5a8198',
        'ghcr.io/txnlab/zs-node@sha256:99a14d52b427475dea1cced1146dd590804866bf936c64327fd2b923431ff0ea',
        'ghcr.io/txnlab/zs-node@sha256:dafa3ff763d491fd91c6b5e06b5d7654c1a6245aa8a6f34846ddf202773dc265',
        'ghcr.io/txnlab/zs-node@sha256:361b764ca7b7b241f6dbcffa018d1c79b64ec306fe8619dda77b47cfe86868b9',
        'ghcr.io/txnlab/zs-node@sha256:cb14c37e10d1879bfca3a3487466d6e6179601f9bc819f830889bb55a2963fd1',
        'ghcr.io/txnlab/zs-node@sha256:ce4b292230e2d6808e60d9426cd5050cfe7318b4421696999bce7f14f22bd13d',
        'ghcr.io/txnlab/zs-node@sha256:6207f731b53ad392df3a189ae9176df35cca5a54a6d194cf5fa8ace2ca8ca773',
        'ghcr.io/txnlab/zs-node@sha256:4e80012f9fe46e7303b70f35f9597a5b801936f1a82ef21ec353fcac55152e47',
    ]
}

export function trustedDstackOSImages(): string[] {
    return [
        '91fd5d69ccee3e5ea4f2aeb8c9b632c4358c4ecfc29ba1aa6fb1e402af209829',
        'feff3645893ad910d4f0e06d8f553cf80a7c9fede2ce0698fa63116283260366',
        '4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623',
    ]
}

/**
 * One trusted dstack image's boot measurements. Mirrors Go's attest.BootChain;
 * a row with empty registers is trusted but not yet measured, and refused.
 */
export interface BootChain {
    osImage: string
    name: string
    mrtd: string
    rtmr1: string
    rtmr2: string
    /** One value per measured instance shape. */
    rtmr0: string[]
}

export function trustedDstackBootChains(): BootChain[] {
    return [
        {
            osImage: '91fd5d69ccee3e5ea4f2aeb8c9b632c4358c4ecfc29ba1aa6fb1e402af209829',
            name: 'dstack-nvidia-0.5.12',
            mrtd: '',
            rtmr1: '',
            rtmr2: '',
            rtmr0: [],
        },
        {
            osImage: 'feff3645893ad910d4f0e06d8f553cf80a7c9fede2ce0698fa63116283260366',
            name: 'dstack-0.6.4',
            mrtd: '2a674327c50218dba880066b349b8d559d749ed68dce33fd651c184a877d084b07a9e583767a7ad5da13ed91deec2b70',
            rtmr1: '0d390cdff163d981adbe90bb1d3666463be9de93a83de9b09ad0fe233974fdddc475731ba40d0bdc523efe8887cf82b8',
            rtmr2: 'df939336955fec7a8d316b4ee4fe7b7e0810194c6911aa61c559882ad17984bfb4a7fc7c3112d25a4968f23bd6b907be',
            rtmr0: [
                '68102e7b524af310f7b7d426ce75481e36c40f5d513a9009c046e9d37e31551f0134d954b496a3357fd61d03f07ffe96',
                'fb14dc139f33d6fcf474bc8332cac001259fb31cfbcb6b34d4ceeb552a2c4466884a0cbde45ad98a05c5c060c23ad65a',
            ],
        },
        {
            osImage: '4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623',
            name: 'dstack-0.6.5',
            mrtd: '2a674327c50218dba880066b349b8d559d749ed68dce33fd651c184a877d084b07a9e583767a7ad5da13ed91deec2b70',
            rtmr1: '2f72a4db2f7de90adeabe55607b0c1cf209fc243bc773f5862d1b00d3bb198e835e99d502e90a24005f0d1368dd24f29',
            rtmr2: '3d9910a33a26a769c5146dea31bea0d2924a7746ad09e121dabe709eddd5c647716f4d89279e0e24d8dbb93f9cdb605b',
            rtmr0: [
                '68102e7b524af310f7b7d426ce75481e36c40f5d513a9009c046e9d37e31551f0134d954b496a3357fd61d03f07ffe96',
                'fb14dc139f33d6fcf474bc8332cac001259fb31cfbcb6b34d4ceeb552a2c4466884a0cbde45ad98a05c5c060c23ad65a',
            ],
        },
    ]
}
